/**
 * Starts the real stack once for the whole run: Postgres, the repo's mock
 * OAuth server and mock upstreams, a gateway, and the client-ts extra mocks
 * (see launch.py). Tests read the URLs with inject('harness').
 */
import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { createInterface } from 'node:readline';
import type { TestProject } from 'vitest/node';

export interface Harness { gateway: string; oauth: string; upstreams: string; xmock: string }

declare module 'vitest' {
  export interface ProvidedContext { harness: Harness }
}

const ROOT = path.resolve(import.meta.dirname, '../../..');
let child: ChildProcess | undefined;

export default async function setup(project: TestProject) {
  const python = process.env.MCPGW_PYTHON ?? path.join(ROOT, '.venv/bin/python');
  child = spawn(python, [path.join(import.meta.dirname, 'launch.py')], {
    cwd: ROOT, stdio: ['pipe', 'pipe', process.env.HARNESS_VERBOSE ? 'inherit' : 'ignore'],
  });
  const harness = await new Promise<Harness>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('the harness did not start within 90 s')), 90_000);
    child!.once('exit', (code) => reject(new Error(`the harness exited early (${code}); run with HARNESS_VERBOSE=1`)));
    createInterface({ input: child!.stdout! }).once('line', (line) => {
      clearTimeout(timer);
      resolve(JSON.parse(line));
    });
  });
  project.provide('harness', harness);
  return async () => {
    child?.stdin?.end();
    await new Promise((r) => { child?.once('exit', r); setTimeout(r, 10_000); });
  };
}
