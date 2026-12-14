import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ValidationArguments, ValidatorConstraint, ValidatorConstraintInterface } from 'class-validator';
import { DEFAULT_PASSWORD_RULES, PasswordPolicy, PasswordRules } from '../../domain/services/password.policy';

/**
 * Password Validator (framework adapter)
 * Builds rules from config and delegates to the domain PasswordPolicy.
 */
@ValidatorConstraint({ name: 'passwordValidation', async: false })
@Injectable()
export class PasswordValidator implements ValidatorConstraintInterface {
  private readonly rules: PasswordRules;

  constructor(configService: ConfigService) {
    const get = <K extends keyof PasswordRules>(key: K): PasswordRules[K] =>
      configService.get<PasswordRules[K]>(`authConfig.password.${key}`, DEFAULT_PASSWORD_RULES[key]);
    this.rules = {
      minLength: get('minLength'),
      maxLength: get('maxLength'),
      requireLowercase: get('requireLowercase'),
      requireUppercase: get('requireUppercase'),
      requireNumbers: get('requireNumbers'),
      requireSpecialCharacters: get('requireSpecialCharacters'),
      specialCharacters: get('specialCharacters'),
      disallowRepeating: get('disallowRepeating'),
      disallowSequential: get('disallowSequential'),
      blacklistCommon: get('blacklistCommon'),
      blockedPasswords: get('blockedPasswords')
    };
  }

  validate(password: string, _args: ValidationArguments): boolean {
    return PasswordPolicy.validate(password, this.rules).isValid;
  }

  defaultMessage(args: ValidationArguments): string {
    const result = PasswordPolicy.validate(args?.value, this.rules);
    return result.isValid ? 'Password validation failed' : result.error;
  }
}
