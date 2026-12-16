// Starts a simulated attack by appending the scenario's log lines to the one configured log file.
// No process is started. Grit reads the file exactly as it would read a real one.
import { appendFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function appendLines(file: string, lines: string[], delayMs: number): Promise<void> {
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  for (let i = 0; i < lines.length; i++) {
    // mode applies only if the file is created here; Grit normally creates it as 0600.
    await appendFile(file, `${lines[i]}\n`, { mode: 0o600 });
    if (delayMs > 0 && i < lines.length - 1) await sleep(delayMs);
  }
}
