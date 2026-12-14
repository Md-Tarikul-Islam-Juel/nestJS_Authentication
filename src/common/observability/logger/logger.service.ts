import {Injectable, LoggerService as NestLoggerService} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import moment from 'moment-timezone';
import {createLogger, format, Logger, transports} from 'winston';
import {PiiMaskerService} from '../../data-protection/pii-masker.service';

/**
 * Enhanced LoggerService following NestJS best practices
 * Combines NestJS Logger with Winston for structured logging
 * Automatically masks PII in all log calls to prevent data leaks
 */
@Injectable()
export class LoggerService implements NestLoggerService {
  private readonly winstonLogger: Logger;
  private readonly isDevelopment: boolean;

  constructor(
    private readonly configService: ConfigService,
    private readonly piiMasker: PiiMaskerService
  ) {
    this.isDevelopment = this.configService.get('NODE_ENV') !== 'production';

    const logLevel = this.configService.get('LOG_LEVEL') || (this.isDevelopment ? 'debug' : 'info');

    this.winstonLogger = createLogger({
      level: logLevel,
      format: format.combine(
        format.timestamp({
          format: () => moment().tz('UTC').format('YYYY-MM-DD HH:mm:ss Z')
        }),
        format.errors({stack: true}),
        format.splat(),
        format.json()
      ),
      defaultMeta: {
        service: 'nestjs-authentication',
        environment: this.configService.get('NODE_ENV') || 'development'
      },
      transports: [
        // Console transport with colors in development
        new transports.Console({
          format: format.combine(
            ...(this.isDevelopment ? [format.colorize()] : []),
            format.printf(({timestamp, level, message, context, details, stack, ...meta}) => {
              return this.formatConsoleOutput({
                timestamp: timestamp as string,
                level,
                message: message as string,
                context: context as string | undefined,
                details,
                stack: stack as string | undefined,
                meta,
                isDevelopment: this.isDevelopment
              });
            })
          )
        }),
        // Error log file
        new transports.File({
          filename: 'logs/error.log',
          level: 'error',
          format: format.combine(format.timestamp(), format.json())
        }),
        // Combined log file
        new transports.File({
          filename: 'logs/combined.log',
          format: format.combine(format.timestamp(), format.json())
        })
      ],
      // Handle exceptions
      exceptionHandlers: [new transports.File({filename: 'logs/exceptions.log'})],
      // Handle promise rejections
      rejectionHandlers: [new transports.File({filename: 'logs/rejections.log'})]
    });
  }

  /**
   * Log debug message
   * ⚠️ AUTOMATIC PII MASKING: All details and messages are automatically masked for PII
   */
  debug(message: string, context?: string, ...args: unknown[]): void {
    this.winstonLogger.debug(this.piiMasker.maskString(message), {
      context: context || this.getContext(),
      ...this.maskArgs(args)
    });
  }

  /**
   * Log info message
   */
  log(message: string, context?: string, ...args: unknown[]): void {
    this.info(message, context, ...args);
  }

  /**
   * Log info message
   * Accepts `info(message, context, details)` or legacy `info({message, details})`.
   * ⚠️ AUTOMATIC PII MASKING: All details and messages are automatically masked for PII
   */
  info(message: string | object, context?: string, details?: unknown): void {
    const entry = this.normalizeEntry(message, undefined, details);
    const maskedDetails = entry.details ? this.maskPiiInValue(entry.details) : undefined;

    this.winstonLogger.info(entry.message, {
      context: context || this.getContext(),
      ...(maskedDetails ? {details: maskedDetails} : {})
    });
  }

  /**
   * Log warning message
   * Supports NestJS `warn(message, context)`, extended `warn(message, context, stack, details)`,
   * `warn(message, context, detailsObject)` and legacy `warn({message, details})`.
   * ⚠️ AUTOMATIC PII MASKING: All details and messages are automatically masked for PII
   */
  warn(message: string | object, context?: string, stack?: unknown, details?: unknown): void {
    this.writeWithStack('warn', message, context, stack, details);
  }

  /**
   * Log error message
   * Supports NestJS `error(message, context, stack)`, extended `error(message, context, stack, details)`,
   * `error(message, context, detailsObject)` and legacy `error({message, stack, details})`.
   * ⚠️ AUTOMATIC PII MASKING: All details and messages are automatically masked for PII
   */
  error(message: string | object, context?: string, stack?: unknown, details?: unknown): void {
    this.writeWithStack('error', message, context, stack, details);
  }

  /**
   * Log verbose message
   * ⚠️ AUTOMATIC PII MASKING: All details and messages are automatically masked for PII
   */
  verbose(message: string, context?: string, ...args: unknown[]): void {
    this.winstonLogger.verbose(this.piiMasker.maskString(message), {
      context: context || this.getContext(),
      ...this.maskArgs(args)
    });
  }

  /** Shared warn/error path: normalizes the call shape, masks PII, writes to winston. */
  private writeWithStack(level: 'warn' | 'error', message: string | object, context: string | undefined, stack: unknown, details: unknown): void {
    const entry = this.normalizeEntry(message, stack, details);
    const maskedDetails = entry.details ? this.maskPiiInValue(entry.details) : undefined;

    this.winstonLogger[level](entry.message, {
      context: context || this.getContext(5),
      ...(entry.stack ? {stack: entry.stack} : {}),
      ...(maskedDetails ? {details: maskedDetails} : {})
    });
  }

  /**
   * Resolve message/stack/details from the supported call shapes.
   * A non-string `stack` argument is treated as details (NestJS-style `warn(msg, ctx, obj)`).
   * The returned message is already PII-masked.
   */
  private normalizeEntry(message: string | object, stack: unknown, details: unknown): {message: string; stack?: string; details?: unknown} {
    const stackAsDetails = typeof stack === 'object' && stack !== null ? stack : undefined;
    let text: string;
    let resolvedStack = typeof stack === 'string' ? stack : undefined;
    let resolvedDetails: unknown = details ?? stackAsDetails;

    if (typeof message === 'string') {
      text = message;
    } else if (message instanceof Error) {
      text = message.message;
    } else {
      // Legacy object format: {message, stack?, details?}
      const legacy = message as {message?: unknown; stack?: unknown; details?: unknown};
      text = typeof legacy.message === 'string' ? legacy.message : JSON.stringify(message);
      resolvedStack ??= typeof legacy.stack === 'string' ? legacy.stack : undefined;
      resolvedDetails ??= legacy.details;
    }

    return {message: this.piiMasker.maskString(text), stack: resolvedStack, details: resolvedDetails};
  }

  private maskArgs(args: unknown[]): Record<string, unknown> {
    const parsedArgs = this.parseArgs(args);
    return Object.keys(parsedArgs).length > 0 ? (this.maskPiiInValue(parsedArgs) as Record<string, unknown>) : {};
  }

  /**
   * Get context from call stack
   * Returns format: "ClassName.methodName()"
   * Example: "SignInUseCase.execute()" or "GlobalExceptionFilter.catch()"
   */
  private getContext(depth: number = 4): string {
    try {
      const stack = new Error().stack;
      const stackLines = stack?.split('\n');
      if (!stackLines || stackLines.length <= depth) {
        return 'UnknownContext';
      }

      const methodLine = stackLines[depth].trim();

      // Match format: "at ClassName.methodName (...)"
      // Example: "at SignInUseCase.execute (/Users/.../sign-in.use-case.ts:42:10)"
      // Example: "at GlobalExceptionFilter.catch (/Users/.../global-exception.filter.ts:60:10)"
      const match = methodLine.match(/at\s+(\w+)\.(\w+)\s+/);
      if (match && match[1] && match[2]) {
        const [, className, methodName] = match;
        return `${className}.${methodName}()`;
      }

      // Fallback: extract from different stack format
      const fallbackMatch = methodLine.match(/\s+(\w+)\s+\(/);
      return fallbackMatch && fallbackMatch[1] ? `${fallbackMatch[1]}()` : 'UnknownContext';
    } catch {
      return 'UnknownContext';
    }
  }

  /**
   * Parse additional arguments for logging
   */
  private parseArgs(args: unknown[]): Record<string, unknown> {
    if (args.length === 0) return {};
    if (args.length === 1 && typeof args[0] === 'object' && args[0] !== null) {
      return args[0] as Record<string, unknown>;
    }
    return {additionalData: args};
  }

  /**
   * Create a child logger with additional context
   */
  setContext(_context: string): LoggerService {
    // Return a new instance with context set (simplified for compatibility)
    void _context; // Parameter intentionally unused for compatibility
    return this;
  }

  /**
   * Format console output with better organization and visual appeal
   */
  private formatConsoleOutput({
    timestamp,
    level,
    message,
    context,
    details,
    stack,
    meta,
    isDevelopment
  }: {
    timestamp: string;
    level: string;
    message: string;
    context?: string;
    details?: unknown;
    stack?: string;
    meta?: Record<string, unknown>;
    isDevelopment: boolean;
  }): string {
    // ANSI color codes
    const colors = {
      reset: '\x1b[0m',
      dim: '\x1b[90m',
      bright: '\x1b[1m',
      cyan: '\x1b[36m',
      yellow: '\x1b[33m',
      red: '\x1b[31m',
      green: '\x1b[32m',
      blue: '\x1b[34m',
      magenta: '\x1b[35m',
      white: '\x1b[37m',
      gray: '\x1b[90m'
    };

    // Emoji/icons for log levels (only in development for better readability)
    const levelIcons: Record<string, string> = isDevelopment
      ? {
          error: '❌',
          warn: '⚠️ ',
          info: 'ℹ️ ',
          debug: '🔍',
          verbose: '📝'
        }
      : {};

    const icon = levelIcons[level.toLowerCase()] || '';

    // Table configuration - wider table to prevent overflow
    const TABLE_WIDTH = 120; // Total table width
    const CONTENT_WIDTH = TABLE_WIDTH - 4; // Content width (minus border │ + space on each side)

    // Helper to create separator line
    const separator = (char: string = '─', length: number = CONTENT_WIDTH, color: string = colors.dim) => {
      return `${color}${char.repeat(length)}${colors.reset}`;
    };

    // Format context with cyan color
    const contextStr = context ? `${colors.cyan}[${context}]${colors.reset}` : '';

    // Format main message header - level is already colored by Winston's colorize
    let output = `${colors.dim}┌${separator('─', CONTENT_WIDTH, colors.dim)}┐${colors.reset}\n`;
    output += `${colors.dim}│${colors.reset} ${timestamp} ${icon}${level} ${contextStr} ${colors.white}${message}${colors.reset}\n`;

    const hasAdditionalInfo = details || stack || (meta && Object.keys(meta).length > 0);

    // Format details with pretty JSON in a box
    if (details) {
      output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      output += `${colors.dim}│${colors.reset} ${colors.bright}${colors.yellow}📋 Details${colors.reset}\n`;
      output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      try {
        const formattedDetails = typeof details === 'string' ? details : JSON.stringify(details, null, 2);
        const detailLines = formattedDetails.split('\n');
        detailLines.forEach((line: string) => {
          // Wrap long lines to match table width
          const maxLength = CONTENT_WIDTH - 2; // Account for padding
          if (line.length > maxLength) {
            // Split long lines at word boundaries or spaces when possible
            let remainingLine = line;
            while (remainingLine.length > 0) {
              if (remainingLine.length <= maxLength) {
                output += `${colors.dim}│${colors.reset} ${colors.white}${remainingLine}${colors.reset}\n`;
                break;
              }
              // Try to break at space or comma for better readability
              let breakPoint = maxLength;
              const spaceIndex = remainingLine.lastIndexOf(' ', maxLength);
              const commaIndex = remainingLine.lastIndexOf(',', maxLength);
              if (spaceIndex > maxLength * 0.7) breakPoint = spaceIndex + 1;
              else if (commaIndex > maxLength * 0.7) breakPoint = commaIndex + 1;

              const chunk = remainingLine.substring(0, breakPoint);
              output += `${colors.dim}│${colors.reset} ${colors.white}${chunk}${colors.reset}\n`;
              remainingLine = '  ' + remainingLine.substring(breakPoint).trimStart();
            }
          } else {
            output += `${colors.dim}│${colors.reset} ${colors.white}${line}${colors.reset}\n`;
          }
        });
      } catch {
        const errorDetails = String(details);
        // Don't truncate error details - show full message
        const errorLines = errorDetails.split('\n');
        errorLines.forEach((line: string) => {
          output += `${colors.dim}│${colors.reset} ${colors.white}${line}${colors.reset}\n`;
        });
      }
    }

    // Format additional metadata
    const filteredMeta = Object.keys(meta || {}).filter(
      key => !['service', 'environment', 'timestamp', 'level', 'message', 'context', 'details', 'stack'].includes(key)
    );
    if (filteredMeta.length > 0) {
      if (details) {
        output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      } else {
        output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      }
      output += `${colors.dim}│${colors.reset} ${colors.bright}${colors.magenta}📦 Metadata${colors.reset}\n`;
      output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      try {
        const metaObj: Record<string, unknown> = {};
        filteredMeta.forEach(key => {
          metaObj[key] = meta?.[key];
        });
        const formattedMeta = JSON.stringify(metaObj, null, 2);
        const metaLines = formattedMeta.split('\n');
        metaLines.forEach((line: string) => {
          // Wrap long lines to match table width
          const maxLength = CONTENT_WIDTH - 2; // Account for padding
          if (line.length > maxLength) {
            let remainingLine = line;
            while (remainingLine.length > 0) {
              if (remainingLine.length <= maxLength) {
                output += `${colors.dim}│${colors.reset} ${colors.white}${remainingLine}${colors.reset}\n`;
                break;
              }
              // Try to break at space or comma
              let breakPoint = maxLength;
              const spaceIndex = remainingLine.lastIndexOf(' ', maxLength);
              const commaIndex = remainingLine.lastIndexOf(',', maxLength);
              if (spaceIndex > maxLength * 0.7) breakPoint = spaceIndex + 1;
              else if (commaIndex > maxLength * 0.7) breakPoint = commaIndex + 1;

              const chunk = remainingLine.substring(0, breakPoint);
              output += `${colors.dim}│${colors.reset} ${colors.white}${chunk}${colors.reset}\n`;
              remainingLine = '  ' + remainingLine.substring(breakPoint).trimStart();
            }
          } else {
            output += `${colors.dim}│${colors.reset} ${colors.white}${line}${colors.reset}\n`;
          }
        });
      } catch {
        const metaStr = JSON.stringify(meta);
        // Don't truncate metadata - show full content
        const metaLines = metaStr.split('\n');
        metaLines.forEach((line: string) => {
          output += `${colors.dim}│${colors.reset} ${colors.white}${line}${colors.reset}\n`;
        });
      }
    }

    // Format stack trace - NEVER truncate stack traces (critical for debugging)
    if (stack) {
      if (details || filteredMeta.length > 0) {
        output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      } else {
        output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      }
      output += `${colors.dim}│${colors.reset} ${colors.bright}${colors.red}🔴 Stack Trace${colors.reset}\n`;
      output += `${colors.dim}├${separator('─', CONTENT_WIDTH, colors.dim)}┤${colors.reset}\n`;
      const stackLines = stack.split('\n');
      stackLines.forEach((line: string, idx: number) => {
        const trimmedLine = line.trim();
        // Wrap long stack trace lines to match table width
        const maxLength = CONTENT_WIDTH - 4; // Account for indent padding
        if (trimmedLine.length > maxLength) {
          // For long stack trace lines, show full line with wrapping
          let remainingLine = trimmedLine;
          const indent = idx === 0 ? '' : '  ';
          while (remainingLine.length > 0) {
            if (remainingLine.length <= maxLength) {
              output += `${colors.dim}│${colors.reset} ${colors.gray}${indent}${remainingLine}${colors.reset}\n`;
              break;
            }
            // Break at space or / for file paths
            let breakPoint = maxLength;
            const spaceIndex = remainingLine.lastIndexOf(' ', maxLength);
            const slashIndex = remainingLine.lastIndexOf('/', maxLength);
            if (spaceIndex > maxLength * 0.6) breakPoint = spaceIndex + 1;
            else if (slashIndex > maxLength * 0.6) breakPoint = slashIndex + 1;

            const chunk = remainingLine.substring(0, breakPoint);
            output += `${colors.dim}│${colors.reset} ${colors.gray}${indent}${chunk}${colors.reset}\n`;
            remainingLine = '   ' + remainingLine.substring(breakPoint).trimStart();
            // Update indent for continuation lines
            if (idx === 0) {
              // First line continuation
            } else {
              // Subsequent line continuation
            }
          }
        } else {
          output += `${colors.dim}│${colors.reset} ${colors.gray}${idx === 0 ? trimmedLine : '  ' + trimmedLine}${colors.reset}\n`;
        }
      });
    }

    // Close the box
    output += `${colors.dim}└${separator('─', CONTENT_WIDTH, colors.dim)}┘${colors.reset}\n`;

    // Add spacing between logs
    if (hasAdditionalInfo || level.toLowerCase() === 'error') {
      output += '\n'; // Extra line for errors and logs with details
    }

    return output;
  }

  /**
   * Automatically mask PII in any value (object, array, or primitive)
   * This is called automatically for all log details to ensure PII is never exposed
   * Following DATABASE_STANDARDS.md: "masking/redaction at ORM & log layers"
   */
  private maskPiiInValue(value: unknown): unknown {
    if (value === null || value === undefined) {
      return value;
    }

    // Snowflake ids are bigint: JSON.stringify throws on bigint, so log them as decimal strings
    if (typeof value === 'bigint') {
      return value.toString();
    }
    if (typeof value === 'object' && !(value instanceof Date) && !(value instanceof Error)) {
      value = JSON.parse(JSON.stringify(value, (_key, v: unknown) => (typeof v === 'bigint' ? v.toString() : v)));
    }

    // Handle arrays
    if (Array.isArray(value)) {
      return value.map(item => this.maskPiiInValue(item));
    }

    // Handle objects (including Prisma models, plain objects, etc.)
    if (typeof value === 'object' && !(value instanceof Date) && !(value instanceof Error)) {
      // Use maskObject to recursively mask all fields
      return this.piiMasker.maskObject(value);
    }

    // Handle strings (mask email addresses, etc.)
    if (typeof value === 'string') {
      return this.piiMasker.maskString(value);
    }

    // Primitives (numbers, booleans, etc.) - no masking needed
    return value;
  }
}
