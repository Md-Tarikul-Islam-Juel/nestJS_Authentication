import {Inject, Injectable} from '@nestjs/common';
import {ValidationArguments, ValidatorConstraint, ValidatorConstraintInterface} from 'class-validator';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {DEFAULT_PASSWORD_RULES, PasswordPolicy, PasswordRules} from '../../domain/services/password.policy';

/**
 * Password Validator (framework adapter)
 * Builds rules from config and delegates to the domain PasswordPolicy.
 */
@ValidatorConstraint({name: 'passwordValidation', async: false})
@Injectable()
export class PasswordValidator implements ValidatorConstraintInterface {
  private readonly rules: PasswordRules;

  constructor(@Inject(authConfig.KEY) config: AuthConfig) {
    const {password} = config;
    this.rules = {
      ...DEFAULT_PASSWORD_RULES,
      minLength: password.minLength,
      maxLength: password.maxLength,
      requireLowercase: password.requireLowercase,
      requireUppercase: password.requireUppercase,
      requireNumbers: password.requireNumbers,
      requireSpecialCharacters: password.requireSpecialCharacters,
      disallowRepeating: password.disallowRepeating,
      disallowSequential: password.disallowSequential,
      blacklistCommon: password.blacklistCommon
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
