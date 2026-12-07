/**
 * Scanning file system wrapper (Guardian P8.15):
 *
 * Wraps any `SftpFileSystem` so files opened for writing are staged under a
 * hidden temporary name in the same directory, scanned on `close()`, and
 * atomically renamed into place only on a clean verdict. Infected or
 * scanner-failed uploads are deleted and return `SSH_FX_FAILURE`.
 *
 * Reads, stats, and directory listings never expose staged files, and
 * abandoned staged files (from clients that disconnect without `CLOSE`) expire
 * and are cleaned up automatically.
 */

import type {
  SftpAttributes,
  SftpDirectoryEntry,
  SftpDirectoryHandle,
  SftpFileHandle,
  SftpFileSystem,
  SftpOpenFlags,
} from '../types'
import { randomBytes } from 'node:crypto'
import { SftpError } from '../errors'
import { normalizeVirtualPath, virtualBasename, virtualDirname } from './paths'

export const DEFAULT_STAGE_PREFIX: string = '.ts-sftp-stage.'
export const DEFAULT_MAX_STAGE_AGE_MS: number = 15 * 60 * 1000

export interface ScanVerdict {
  clean: boolean
  signature?: string
  reason?: string
}

export interface UploadScanner {
  scan: (data: Uint8Array, meta: { path: string; size: number }) => ScanVerdict | Promise<ScanVerdict>
}

export interface ScanningFileSystemOptions {
  /** Prefix used for hidden staged upload files. Defaults to `.ts-sftp-stage.`. */
  stagePrefix?: string
  /** Age in ms after which abandoned staged files are expired and deleted. Defaults to 15 minutes. */
  maxStageAgeMs?: number
  /** Clock function override for deterministic expiry tests. */
  now?: () => number
  /** Optional callback invoked whenever an upload is rejected by the scanner. */
  onReject?: (path: string, verdict: ScanVerdict) => void
}

/** Minimal duck-typed interface matching `@zig-utils/anti-virus`'s `ZavEngine`. */
export interface ZavEngineLike {
  scanBuffer: (bytes: Uint8Array) => { verdict: string; signature?: string | null }
}

/**
 * Ready-made scanner adapter over `@zig-utils/anti-virus` (`ZavEngine`).
 * Kept structurally typed so `ts-sftp` has no hard dependency on `@zig-utils/anti-virus`.
 */
export function createZavScanner(engine: ZavEngineLike): UploadScanner {
  return {
    scan(data: Uint8Array): ScanVerdict {
      const res = engine.scanBuffer(data)
      if (res.verdict === 'clean') return { clean: true }
      return {
        clean: false,
        signature: res.signature ?? undefined,
        reason: res.verdict === 'infected' ? `malware detected: ${res.signature ?? 'unknown'}` : `scan verdict: ${res.verdict}`,
      }
    },
  }
}

interface StagedHandle extends SftpFileHandle {
  readonly innerHandle: SftpFileHandle
  readonly finalPath: string
  readonly stagedPath: string
  readonly createdAt: number
}

interface WrappedDirectoryHandle extends SftpDirectoryHandle {
  readonly innerHandle: SftpDirectoryHandle
}

function makeStagePath(finalPath: string, prefix: string): string {
  const dir = virtualDirname(finalPath)
  const token = randomBytes(12).toString('hex')
  const name = `${prefix}${token}`
  return dir === '/' ? `/${name}` : `${dir}/${name}`
}

async function readAllFromInner(inner: SftpFileSystem, path: string): Promise<Uint8Array> {
  const handle = await inner.open(
    path,
    { read: true, write: false, append: false, create: false, truncate: false, exclusive: false },
    {},
  )
  try {
    const chunks: Uint8Array[] = []
    let offset = 0
    let total = 0
    while (true) {
      const chunk = await inner.read(handle, offset, 64 * 1024)
      if (!chunk || chunk.length === 0) break
      chunks.push(chunk)
      offset += chunk.length
      total += chunk.length
    }
    const out = new Uint8Array(total)
    let pos = 0
    for (const c of chunks) {
      out.set(c, pos)
      pos += c.length
    }
    return out
  }
  finally {
    await inner.close(handle)
  }
}

export interface ScanningFileSystem extends SftpFileSystem {
  /** Remove abandoned staged files older than `maxStageAgeMs` in a directory. */
  cleanupExpired: (dirPath?: string) => Promise<number>
}

/**
 * Wrap `inner` so every written file is staged, scanned on `close()`, and
 * revealed atomically only if the scanner returns `{ clean: true }`.
 */
export function scanningFileSystem(
  inner: SftpFileSystem,
  scanner: UploadScanner,
  options: ScanningFileSystemOptions = {},
): ScanningFileSystem {
  const stagePrefix = options.stagePrefix ?? DEFAULT_STAGE_PREFIX
  const maxStageAgeMs = options.maxStageAgeMs ?? DEFAULT_MAX_STAGE_AGE_MS
  const now = options.now ?? (() => Date.now())

  const activeStaged = new Map<SftpFileHandle, StagedHandle>()
  const activeStagedPaths = new Set<string>()
  const activeDirs = new Map<SftpDirectoryHandle, WrappedDirectoryHandle>()

  function isStagedName(name: string): boolean {
    return name.startsWith(stagePrefix)
  }

  function assertNotStagedPath(path: string): string {
    const normalized = normalizeVirtualPath(path)
    if (isStagedName(virtualBasename(normalized))) {
      throw SftpError.noSuchFile(path)
    }
    return normalized
  }

  async function cleanupExpired(dirPath = '/'): Promise<number> {
    const normalizedDir = normalizeVirtualPath(dirPath)
    let removed = 0
    let dirHandle: SftpDirectoryHandle
    try {
      dirHandle = await inner.opendir(normalizedDir)
    }
    catch {
      return 0
    }
    try {
      const cutoffSec = Math.floor((now() - maxStageAgeMs) / 1000)
      while (true) {
        const batch = await inner.readdir(dirHandle)
        if (!batch || batch.length === 0) break
        for (const entry of batch) {
          if (!isStagedName(entry.filename)) continue
          const full = normalizedDir === '/' ? `/${entry.filename}` : `${normalizedDir}/${entry.filename}`
          if (activeStagedPaths.has(full)) continue
          const mtime = entry.attributes.mtime
          if (mtime !== undefined && mtime <= cutoffSec) {
            try {
              await inner.remove(full)
              removed++
            }
            catch {
              // Ignore concurrent removal.
            }
          }
        }
      }
    }
    finally {
      await inner.close(dirHandle).catch(() => {})
    }
    return removed
  }

  const fs: ScanningFileSystem = {
    cleanupExpired,

    async open(path: string, flags: SftpOpenFlags, attributes: SftpAttributes): Promise<SftpFileHandle> {
      const normalized = assertNotStagedPath(path)
      const isWrite = flags.write || flags.create || flags.truncate || flags.append
      if (!isWrite) {
        return inner.open(normalized, flags, attributes)
      }

      if (flags.exclusive) {
        let exists = false
        try {
          await inner.stat(normalized)
          exists = true
        }
        catch {
          exists = false
        }
        if (exists) throw SftpError.failure(`file already exists: ${normalized}`)
      }

      const stagedPath = makeStagePath(normalized, stagePrefix)
      const stageHandle = await inner.open(
        stagedPath,
        { read: true, write: true, append: false, create: true, truncate: true, exclusive: true },
        attributes,
      )

      // Preserve existing contents when appending or opening read-write without truncation.
      if (!flags.truncate && (flags.append || flags.read)) {
        try {
          const existing = await readAllFromInner(inner, normalized)
          if (existing.length > 0) {
            await inner.write(stageHandle, 0, existing)
          }
        }
        catch {
          // File did not exist yet; start empty.
        }
      }

      const wrapped: StagedHandle = {
        path: normalized,
        innerHandle: stageHandle,
        finalPath: normalized,
        stagedPath,
        createdAt: now(),
      }
      activeStaged.set(wrapped, wrapped)
      activeStagedPaths.add(stagedPath)
      return wrapped
    },

    async read(handle: SftpFileHandle, offset: number, length: number): Promise<Uint8Array | undefined> {
      const staged = activeStaged.get(handle)
      return inner.read(staged ? staged.innerHandle : handle, offset, length)
    },

    async write(handle: SftpFileHandle, offset: number, data: Uint8Array): Promise<void> {
      const staged = activeStaged.get(handle)
      return inner.write(staged ? staged.innerHandle : handle, offset, data)
    },

    async close(handle: SftpFileHandle | SftpDirectoryHandle): Promise<void> {
      const dir = activeDirs.get(handle as SftpDirectoryHandle)
      if (dir) {
        activeDirs.delete(handle as SftpDirectoryHandle)
        await inner.close(dir.innerHandle)
        return
      }

      const staged = activeStaged.get(handle as SftpFileHandle)
      if (!staged) {
        await inner.close(handle)
        return
      }

      activeStaged.delete(handle as SftpFileHandle)
      try {
        await inner.close(staged.innerHandle)
        const bytes = await readAllFromInner(inner, staged.stagedPath)
        let verdict: ScanVerdict
        try {
          verdict = await scanner.scan(bytes, { path: staged.finalPath, size: bytes.length })
        }
        catch (err) {
          verdict = { clean: false, reason: err instanceof Error ? err.message : 'scanner error' }
        }

        if (!verdict.clean) {
          await inner.remove(staged.stagedPath).catch(() => {})
          options.onReject?.(staged.finalPath, verdict)
          const detail = verdict.signature ? `${verdict.signature} detected` : (verdict.reason ?? 'upload rejected by scanner')
          throw SftpError.failure(`upload rejected: ${detail}`)
        }

        await inner.rename(staged.stagedPath, staged.finalPath)
      }
      catch (err) {
        await inner.remove(staged.stagedPath).catch(() => {})
        throw err
      }
      finally {
        activeStagedPaths.delete(staged.stagedPath)
      }
    },

    async fstat(handle: SftpFileHandle): Promise<SftpAttributes> {
      const staged = activeStaged.get(handle)
      return inner.fstat(staged ? staged.innerHandle : handle)
    },

    async fsetstat(handle: SftpFileHandle, attributes: SftpAttributes): Promise<void> {
      const staged = activeStaged.get(handle)
      return inner.fsetstat(staged ? staged.innerHandle : handle, attributes)
    },

    async opendir(path: string): Promise<SftpDirectoryHandle> {
      const normalized = assertNotStagedPath(path)
      const innerHandle = await inner.opendir(normalized)
      const wrapped: WrappedDirectoryHandle = { path: normalized, innerHandle }
      activeDirs.set(wrapped, wrapped)
      return wrapped
    },

    async readdir(handle: SftpDirectoryHandle): Promise<SftpDirectoryEntry[] | undefined> {
      const wrapped = activeDirs.get(handle)
      const target = wrapped ? wrapped.innerHandle : handle
      const dirPath = wrapped ? wrapped.path : handle.path
      const cutoffSec = Math.floor((now() - maxStageAgeMs) / 1000)

      while (true) {
        const batch = await inner.readdir(target)
        if (!batch) return undefined
        const visible: SftpDirectoryEntry[] = []
        for (const entry of batch) {
          if (isStagedName(entry.filename)) {
            const full = dirPath === '/' ? `/${entry.filename}` : `${dirPath}/${entry.filename}`
            if (!activeStagedPaths.has(full) && entry.attributes.mtime !== undefined && entry.attributes.mtime <= cutoffSec) {
              await inner.remove(full).catch(() => {})
            }
            continue
          }
          visible.push(entry)
        }
        if (visible.length > 0) return visible
      }
    },

    async stat(path: string): Promise<SftpAttributes> {
      return inner.stat(assertNotStagedPath(path))
    },

    async lstat(path: string): Promise<SftpAttributes> {
      return inner.lstat(assertNotStagedPath(path))
    },

    async setstat(path: string, attributes: SftpAttributes): Promise<void> {
      return inner.setstat(assertNotStagedPath(path), attributes)
    },

    async remove(path: string): Promise<void> {
      return inner.remove(assertNotStagedPath(path))
    },

    async mkdir(path: string, attributes: SftpAttributes): Promise<void> {
      return inner.mkdir(assertNotStagedPath(path), attributes)
    },

    async rmdir(path: string): Promise<void> {
      return inner.rmdir(assertNotStagedPath(path))
    },

    async realpath(path: string): Promise<string> {
      return inner.realpath(assertNotStagedPath(path))
    },

    async rename(from: string, to: string): Promise<void> {
      return inner.rename(assertNotStagedPath(from), assertNotStagedPath(to))
    },

    ...(inner.readlink ? { readlink: (path: string) => inner.readlink!(assertNotStagedPath(path)) } : {}),
    ...(inner.symlink ? { symlink: (target: string, path: string) => inner.symlink!(target, assertNotStagedPath(path)) } : {}),
  }

  return fs
}
