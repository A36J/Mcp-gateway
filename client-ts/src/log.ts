/** A small logger seam. Hosts plug in their own; tests use MemoryLogger. */
export type Level = 'debug' | 'info' | 'warn' | 'error';
export interface LogEvent { level: Level; msg: string; data?: Record<string, unknown> }
export interface Logger { log(level: Level, msg: string, data?: Record<string, unknown>): void }

export class MemoryLogger implements Logger {
  readonly events: LogEvent[] = [];
  log(level: Level, msg: string, data?: Record<string, unknown>): void {
    this.events.push({ level, msg, data });
  }
  find(pattern: RegExp): LogEvent[] {
    return this.events.filter((e) => pattern.test(e.msg));
  }
}

export const consoleLogger: Logger = {
  log(level, msg, data) {
    (level === 'error' || level === 'warn' ? console.error : console.log)(`[mcpgw-client] ${level}: ${msg}`, data ?? '');
  },
};
