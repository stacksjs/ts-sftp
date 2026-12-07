import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { LocalFileSystem } from '../src/filesystem/local'
import { createZavScanner, DEFAULT_STAGE_PREFIX, scanningFileSystem } from '../src/filesystem/scanning'
import { generateHostKeyFiles } from '../src/keys'
import { SftpServer } from '../src/server'

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
const clientAvailable = (await Bun.$`which sftp`.quiet().nothrow()).exitCode === 0

function makeEicarScanner() {
  return createZavScanner({
    scanBuffer(bytes: Uint8Array) {
      const text = new TextDecoder().decode(bytes)
      if (text.includes('EICAR-STANDARD-ANTIVIRUS-TEST-FILE')) {
        return { verdict: 'infected', signature: 'Eicar-Test-Signature' }
      }
      return { verdict: 'clean', signature: null }
    },
  })
}

describe('scanningFileSystem (P8.15)', () => {
  it('stages uploads invisibly until CLOSE and reveals clean files only after CLOSE', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ts-sftp-scan-unit-'))
    try {
      const fs = scanningFileSystem(new LocalFileSystem(dir), makeEicarScanner())
      const handle = await fs.open(
        '/report.txt',
        { read: false, write: true, append: false, create: true, truncate: true, exclusive: false },
        {},
      )
      await fs.write(handle, 0, new TextEncoder().encode('hello clean world'))

      // Target file must NOT exist before CLOSE, and staged file must be hidden from readdir/stat.
      await expect(fs.stat('/report.txt')).rejects.toThrow()
      const dh = await fs.opendir('/')
      const names: string[] = []
      while (true) {
        const batch = await fs.readdir(dh)
        if (!batch) break
        names.push(...batch.map((e) => e.filename))
      }
      await fs.close(dh)
      expect(names).not.toContain('report.txt')
      expect(names.some((n) => n.startsWith(DEFAULT_STAGE_PREFIX))).toBe(false)

      // Disk has the hidden staged file right now.
      const diskBefore = await readdir(dir)
      expect(diskBefore.some((n) => n.startsWith(DEFAULT_STAGE_PREFIX))).toBe(true)
      expect(diskBefore).not.toContain('report.txt')

      // Direct stat/open on the staged filename is denied as NO_SUCH_FILE.
      const stagedName = diskBefore.find((n) => n.startsWith(DEFAULT_STAGE_PREFIX))!
      await expect(fs.stat(`/${stagedName}`)).rejects.toThrow()

      // Closing scans and atomically renames into place.
      await fs.close(handle)
      expect(await readFile(join(dir, 'report.txt'), 'utf8')).toBe('hello clean world')
      expect((await readdir(dir)).filter((n) => n.startsWith(DEFAULT_STAGE_PREFIX))).toEqual([])
    }
    finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('rejects EICAR on CLOSE, deletes staged file, and leaves nothing at the target path', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ts-sftp-scan-eicar-'))
    try {
      const rejected: string[] = []
      const fs = scanningFileSystem(new LocalFileSystem(dir), makeEicarScanner(), {
        onReject: (path) => rejected.push(path),
      })
      const handle = await fs.open(
        '/eicar.com',
        { read: false, write: true, append: false, create: true, truncate: true, exclusive: false },
        {},
      )
      await fs.write(handle, 0, new TextEncoder().encode(EICAR))
      await expect(fs.close(handle)).rejects.toThrow(/Eicar-Test-Signature/)
      expect(rejected).toEqual(['/eicar.com'])
      expect(await readdir(dir)).toEqual([])
    }
    finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('expires abandoned staged files from clients that never sent CLOSE', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ts-sftp-scan-expire-'))
    try {
      const staleFile = join(dir, `${DEFAULT_STAGE_PREFIX}abandoned123`)
      await writeFile(staleFile, 'partial upload')
      const past = new Date(Date.now() - 60 * 60 * 1000)
      await utimes(staleFile, past, past)

      const fs = scanningFileSystem(new LocalFileSystem(dir), makeEicarScanner(), {
        maxStageAgeMs: 60_000,
      })
      const removed = await fs.cleanupExpired('/')
      expect(removed).toBe(1)
      expect(await readdir(dir)).toEqual([])
    }
    finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})

describe.skipIf(!clientAvailable)('scanningFileSystem over a real SFTP session', () => {
  let workspace: string
  let root: string
  let userKey: string
  let server: SftpServer
  let port: number

  async function sftp(commands: string[]): Promise<{ output: string; exitCode: number }> {
    const batch = join(workspace, `batch-${Math.random().toString(36).slice(2)}.txt`)
    await writeFile(batch, `${commands.join('\n')}\n`)
    const result = await Bun.$`sftp -b ${batch} -P ${port} -i ${userKey} \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
      -o IdentitiesOnly=yes -o PreferredAuthentications=publickey deploy@127.0.0.1`
      .cwd(workspace)
      .quiet()
      .nothrow()
    return { output: result.stdout.toString() + result.stderr.toString(), exitCode: result.exitCode }
  }

  beforeAll(async () => {
    workspace = await mkdtemp(join(tmpdir(), 'ts-sftp-scan-e2e-'))
    root = join(workspace, 'served')
    await mkdir(root, { recursive: true })

    const client = generateHostKeyFiles('client')
    userKey = join(workspace, 'client_key')
    await writeFile(userKey, client.privateKey, { mode: 0o600 })
    await chmod(userKey, 0o600)

    const scanner = makeEicarScanner()
    server = new SftpServer({
      port: 0,
      hostname: '127.0.0.1',
      hostKeys: [generateHostKeyFiles('host').privateKey],
      root,
      users: { deploy: { publicKeys: [client.publicKey] } },
      createFileSystem: () => scanningFileSystem(new LocalFileSystem(root), scanner),
      logger: {},
    })
    port = server.listen().port
  })

  afterAll(async () => {
    await server.stop()
    await rm(workspace, { recursive: true, force: true })
  })

  it('refuses EICAR over a real SFTP session and leaves no file at the target path', async () => {
    await writeFile(join(workspace, 'eicar.com'), EICAR)
    const res = await sftp(['put eicar.com eicar.com'])
    expect(res.exitCode).not.toBe(0)
    expect(await readdir(root)).toEqual([])
  })

  it('accepts a clean upload over a real SFTP session and reveals it after CLOSE', async () => {
    await writeFile(join(workspace, 'clean.txt'), 'clean sftp payload\n')
    const res = await sftp(['put clean.txt clean.txt', 'get clean.txt downloaded.txt'])
    expect(res.exitCode).toBe(0)
    expect(await readFile(join(root, 'clean.txt'), 'utf8')).toBe('clean sftp payload\n')
    expect(await readFile(join(workspace, 'downloaded.txt'), 'utf8')).toBe('clean sftp payload\n')
  })
})
