import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AUTH_MESSAGES } from '../../../_shared/constants';
import { LoginSource } from '../../domain/enums/login-source.enum';
import type { JwtServicePort, TokenConfig, Tokens } from '../../domain/ports/jwt-service.port';
import { OAuthSignInCommand } from '../commands/oauth-sign-in.command';
import { JWT_SERVICE_PORT } from '../di-tokens';
import { UserMapper, UserMapperInput } from '../mappers/user.mapper';
import { CommonAuthService } from '../services/common-auth.service';
import { LastActivityTrackService } from '../services/last-activity-track.service';
import { OTP_GENERATOR_PORT } from '../di-tokens';
import type { OtpGeneratorPort } from '../../domain/ports/otp-generator.port';
import { PASSWORD_HASHER_PORT } from '../di-tokens';
import type { PasswordHasherPort } from '../../domain/ports/password-hasher.port';
import { UserService } from '../services/user.service';
import type { ExistingUserInterface } from '../types/auth.types';
import { createTokenConfig } from './token-config.factory';
import type { OAuthInput } from '../types/auth-inputs.type';
import type { SignInResult } from '../types/auth-results.type';

@Injectable()
export class OAuthSignInUseCase {
  private readonly saltRounds: number;
  private readonly tokenConfig: TokenConfig;

  constructor(
    private readonly configService: ConfigService,
    private readonly userService: UserService,
    @Inject(JWT_SERVICE_PORT)
    private readonly jwtService: JwtServicePort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    private readonly commonAuthService: CommonAuthService,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    private readonly lastActivityService: LastActivityTrackService
  ) {
    this.saltRounds = this.configService.get<number>('authConfig.bcryptSaltRounds') ?? 10;
    this.tokenConfig = createTokenConfig(this.configService);
  }

  async execute(command: OAuthSignInCommand): Promise<SignInResult> {
    const {email} = command;

    let existingUser = await this.userService.findUserByEmail(email);

    if (!existingUser) {
      // Register new user via OAuth
      const randomPassword = this.otpGenerator.generate(10);
      const hashedPassword = await this.passwordHasher.hash(randomPassword, this.saltRounds);
      
      const newUserPayload: OAuthInput = {
        email: command.email,
        firstName: command.firstName ?? '',
        lastName: command.lastName ?? '',
        mfaEnabled: command.mfaEnabled
      };

      existingUser = await this.userService.createUser(
        newUserPayload,
        hashedPassword,
        command.loginSource as LoginSource,
        true
      );
    }

    // Generate and update logoutPin for token validation
    const newLogoutPin = this.otpGenerator.generate(6);
    await this.userService.updateLogoutPin(existingUser.id, newLogoutPin);

    // Update the user object with new logoutPin for token generation
    const userWithLogoutPin: ExistingUserInterface & {logoutPin: string} = {...existingUser, logoutPin: newLogoutPin};

    const sanitizedUserDataForToken = this.commonAuthService.sanitizeForToken(userWithLogoutPin, ['password']);
    const sanitizedUserDataForResponse = this.commonAuthService.removeSensitiveData(existingUser, [
      'password',
      'verified',
      'isForgetPassword',
      'logoutPin',
      'authorizerId',
      'loginSource',
      'lastActivityAt',
      'accountLockedUntil',
      'mfaEnabled',
      'failedOtpAttempts',
      'updatedAt'
    ]);

    await this.lastActivityService.updateLastActivityInDB(existingUser.id);

    const tokens: Tokens = await this.jwtService.generateTokens(sanitizedUserDataForToken, this.tokenConfig);

    return this.buildSigninResponse(
      sanitizeForMapper(sanitizedUserDataForResponse),
      tokens,
      AUTH_MESSAGES.SIGNIN_SUCCESSFUL
    );
  }

  private buildSigninResponse(userData: UserMapperInput, tokens: Tokens, message: string): SignInResult {
    return {
      success: true,
      message,
      tokens,
      data: {
        user: UserMapper.toSignInResponse(userData)
      }
    };
  }
}

function sanitizeForMapper(user: Record<string, any>): UserMapperInput {
  return {
    id: user.id,
    email: user.email,
    firstName: user.firstName,
    lastName: user.lastName
  };
}
