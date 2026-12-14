/**
 * Password Policy (domain service)
 * Pure business rules for password strength. No framework, no I/O.
 * Rules are supplied by the caller (built from config in the interface layer).
 */
export interface PasswordRules {
  minLength: number;
  maxLength: number;
  requireLowercase: boolean;
  requireUppercase: boolean;
  requireNumbers: boolean;
  requireSpecialCharacters: boolean;
  specialCharacters: string;
  disallowRepeating: boolean;
  disallowSequential: boolean;
  blacklistCommon: boolean;
  blockedPasswords: string[];
}

export type PasswordCheck = { isValid: true } | { isValid: false; error: string };

export const DEFAULT_PASSWORD_RULES: PasswordRules = {
  minLength: 8,
  maxLength: 32,
  requireLowercase: true,
  requireUppercase: true,
  requireNumbers: true,
  requireSpecialCharacters: true,
  specialCharacters: '!@#$%^&*()_+[]{}|;:,.<>?',
  disallowRepeating: true,
  disallowSequential: true,
  blacklistCommon: true,
  blockedPasswords: ['123456', 'password', '123456789', 'qwerty', '12345', '12345678', 'abc123', 'password1']
};

const SEQUENTIAL_PATTERN =
  /(?:012|123|234|345|456|567|678|789|890|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i;

export class PasswordPolicy {
  static validate(password: unknown, rules: PasswordRules = DEFAULT_PASSWORD_RULES): PasswordCheck {
    if (!password || typeof password !== 'string') {
      return { isValid: false, error: 'Password is required' };
    }
    if (password.length < rules.minLength) {
      return { isValid: false, error: `Password must be at least ${rules.minLength} characters long` };
    }
    if (password.length > rules.maxLength) {
      return { isValid: false, error: `Password must be at most ${rules.maxLength} characters long` };
    }
    if (rules.requireLowercase && !/[a-z]/.test(password)) {
      return { isValid: false, error: 'Password must contain at least one lowercase letter' };
    }
    if (rules.requireUppercase && !/[A-Z]/.test(password)) {
      return { isValid: false, error: 'Password must contain at least one uppercase letter' };
    }
    if (rules.requireNumbers && !/\d/.test(password)) {
      return { isValid: false, error: 'Password must contain at least one number' };
    }
    if (rules.requireSpecialCharacters) {
      const escaped = rules.specialCharacters.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&');
      if (!new RegExp(`[${escaped}]`).test(password)) {
        return {
          isValid: false,
          error: `Password must contain at least one special character (${rules.specialCharacters})`
        };
      }
    }
    if (rules.disallowRepeating && /(.)\1{1,}/.test(password)) {
      return { isValid: false, error: 'Password must not contain consecutive repeating characters' };
    }
    if (rules.disallowSequential && SEQUENTIAL_PATTERN.test(password)) {
      return { isValid: false, error: 'Password must not contain sequential characters' };
    }
    if (rules.blacklistCommon && rules.blockedPasswords.includes(password.toLowerCase())) {
      return { isValid: false, error: 'The password provided is too common and not allowed.' };
    }
    return { isValid: true };
  }
}
