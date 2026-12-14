import {Injectable} from '@nestjs/common';
import type {TokenPayload} from '../../domain/ports/jwt-service.port';
import type {ExistingUser} from '../types/auth.types';

/**
 * Common Auth Service
 * Application layer service for common auth-related operations
 * Used by application use-cases for data sanitization and common utilities
 */
@Injectable()
export class CommonAuthService {
  /**
   * Sanitize user data for token generation
   * Ensures required fields (id, email) are preserved while removing sensitive data
   * @param user - User object to sanitize (ExistingUser or similar)
   * @param sensitiveFields - Array of field names to remove
   * @returns Sanitized TokenPayload with required fields preserved
   */
  sanitizeForToken(user: ExistingUser | {id: number; email: string; [key: string]: unknown}, sensitiveFields: string[]): TokenPayload {
    const sanitized = {...user};

    sensitiveFields.forEach(field => {
      delete sanitized[field as keyof typeof sanitized];
    });

    // Ensure required fields are present
    if (!sanitized.id || !sanitized.email) {
      throw new Error('User object must contain id and email for token generation');
    }

    return sanitized as TokenPayload;
  }
}
