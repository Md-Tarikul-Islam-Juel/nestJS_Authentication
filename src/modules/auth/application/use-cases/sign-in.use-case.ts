import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidCredentialsError} from '../../domain/errors/invalid-credentials.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {EmailServicePort} from '../../domain/ports/email.service.port';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {SignInCommand} from '../commands/sign-in.command';
import {EMAIL_SERVICE_PORT, JTI_ALLOWLIST_PORT, JTI_GENERATOR_PORT, JWT_SERVICE_PORT, LOGGER_PORT, USER_SESSION_INDEX_PORT} from '../di-tokens';
import {UserMapper, UserMapperInput} from '../mappers/user.mapper';
import {CommonAuthService} from '../services/common-auth.service';
import {LastActivityTrackService} from '../services/last-activity-track.service';
import {OTP_GENERATOR_PORT} from '../di-tokens';
import type {OtpGeneratorPort} from '../../domain/ports/otp-generator.port';
import {OtpService} from '../services/otp.service';
import {UserService} from '../services/user.service';
import {createTokenConfig} from './token-config.factory';
import type {SignInResult} from '../types/auth-results.type';

import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import type {JtiGeneratorPort} from '../../domain/ports/jti-generator.port';
import type {JwtServicePort, TokenConfig, Tokens} from '../../domain/ports/jwt-service.port';
import {durationToSeconds} from '@common/utils/duration';
@Injectable()
export class SignInUseCase {
  private readonly otpExpireTime: number;
  private readonly tokenConfig: TokenConfig;

  constructor(
    private readonly configService: ConfigService,
    @Inject(LOGGER_PORT)
    private readonly logger: LoggerPort,
    private readonly userService: UserService,
    private readonly otpService: OtpService,
    @Inject(JWT_SERVICE_PORT)
    private readonly jwtService: JwtServicePort,
    @Inject(EMAIL_SERVICE_PORT)
    private readonly emailService: EmailServicePort,
    private readonly commonAuthService: CommonAuthService,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    private readonly lastActivityService: LastActivityTrackService,
    @Inject(JTI_GENERATOR_PORT) private readonly jtiProvider: JtiGeneratorPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(USER_SESSION_INDEX_PORT) private readonly userSessionIndex: UserSessionIndexPort
  ) {
    this.otpExpireTime = this.configService.getOrThrow<number>('authConfig.otp.otpExpireTime');
    this.tokenConfig = createTokenConfig(this.configService);
  }

  async execute(command: SignInCommand): Promise<SignInResult> {
    const existingUser = await this.userService.findUserByEmail(command.email);

    if (!existingUser) {
      throw new UserNotFoundError(command.email);
    }

    await this.lastActivityService.updateLastActivityInDB(existingUser.id);

    try {
      this.userService.authenticateUser(existingUser, command.password);
    } catch (error) {
      if (error instanceof InvalidCredentialsError || error instanceof UserNotVerifiedError) {
        throw error;
      }

      // Log unexpected errors for debugging (PII automatically masked)
      this.logger.error('Unexpected error during user authentication', 'SignInUseCase', error instanceof Error ? error.stack : undefined, {
        email: command.email,
        error: error instanceof Error ? error.message : String(error),
        errorType: error?.constructor?.name || 'Unknown'
      });

      throw new InvalidCredentialsError();
    }

    await this.userService.updateForgotPasswordStatus(existingUser.email, false);

    if (existingUser.mfaEnabled) {
      const otp = this.otpGenerator.generate(6);
      const otpExpireTime = this.otpExpireTime;
      await this.otpService.storeOtp(existingUser.email, otp, otpExpireTime);
      await this.emailService.sendOtpEmail(existingUser.email, otp, otpExpireTime);

      this.logger.info({message: `MFA enabled for user ${existingUser.email}, OTP sent.`});

      return {
        success: true,
        message: 'Please check your email for a verification code to complete sign-in.',
        mfa: {
          enabled: true,
          type: 'email'
        }
      };
    }

    const sanitizedUserDataForToken = this.commonAuthService.sanitizeForToken(existingUser, ['password']);

    // Generate session and jti, allowlist in Redis for rotation checks
    const sessionId = this.jtiProvider.generateSessionId();
    const jti = this.jtiProvider.generateJti();

    const refreshTtlSeconds = durationToSeconds(this.tokenConfig.jweJwtRefreshTokenExpireTime);
    await this.jtiAllowlist.setCurrentJtiForSession(sessionId, jti, refreshTtlSeconds);
    // Track session for user (for logout-all)
    await this.userSessionIndex.addSession(existingUser.id, sessionId, refreshTtlSeconds);

    const tokens: Tokens = await this.jwtService.generateTokens({...sanitizedUserDataForToken, sid: sessionId, jti}, this.tokenConfig);

    return this.buildSigninResponse(existingUser, tokens, AUTH_MESSAGES.SIGNIN_SUCCESSFUL);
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
