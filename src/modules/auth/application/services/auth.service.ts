import {Injectable} from '@nestjs/common';
import type {ChangePasswordCommand} from '../commands/change-password.command';
import type {ForgetPasswordCommand} from '../commands/forget-password.command';
import type {LogoutAllDevicesCommand} from '../commands/logout-all-devices.command';
import type {OAuthSignInCommand} from '../commands/oauth-sign-in.command';
import type {RecordUserActivityCommand} from '../commands/record-user-activity.command';
import type {RefreshTokenCommand} from '../commands/refresh-token.command';
import type {RegisterUserCommand} from '../commands/register-user.command';
import type {ResendOtpCommand} from '../commands/resend-otp.command';
import type {ResetPasswordCommand} from '../commands/reset-password.command';
import type {SignInCommand} from '../commands/sign-in.command';
import type {VerifyOtpCommand} from '../commands/verify-otp.command';
import type {Tokens} from '../../domain/ports/jwt-service.port';
import type {OtpSentResult, RegisterResult, SessionResult, SignInResult} from '../types/auth-results.type';
import {ChangePasswordUseCase} from '../use-cases/change-password.usecase';
import {FlushUserActivityUseCase, type FlushUserActivityResult} from '../use-cases/flush-user-activity.usecase';
import {ForgetPasswordUseCase} from '../use-cases/forget-password.usecase';
import {LogoutAllDevicesUseCase} from '../use-cases/logout-all-devices.usecase';
import {OAuthSignInUseCase} from '../use-cases/oauth-sign-in.usecase';
import {RecordUserActivityUseCase} from '../use-cases/record-user-activity.usecase';
import {RefreshTokenUseCase} from '../use-cases/refresh-token.usecase';
import {RegisterUserUseCase} from '../use-cases/register-user.usecase';
import {ResendOtpUseCase} from '../use-cases/resend-otp.usecase';
import {ResetPasswordUseCase} from '../use-cases/reset-password.usecase';
import {SignInUseCase} from '../use-cases/sign-in.usecase';
import {VerifyOtpUseCase} from '../use-cases/verify-otp.usecase';

/**
 * Thin facade used by the controller: receives a Command built by the controller,
 * runs one use case and returns its domain result. No business logic here.
 */
@Injectable()
export class AuthService {
  constructor(
    // Sign-up & sign-in
    private readonly registerUserUseCase: RegisterUserUseCase,
    private readonly signInUseCase: SignInUseCase,
    // OTP
    private readonly verifyOtpUseCase: VerifyOtpUseCase,
    private readonly resendOtpUseCase: ResendOtpUseCase,
    // Password
    private readonly forgetPasswordUseCase: ForgetPasswordUseCase,
    private readonly resetPasswordUseCase: ResetPasswordUseCase,
    private readonly changePasswordUseCase: ChangePasswordUseCase,
    // Session
    private readonly refreshTokenUseCase: RefreshTokenUseCase,
    private readonly logoutAllDevicesUseCase: LogoutAllDevicesUseCase,
    // OAuth
    private readonly oAuthSignInUseCase: OAuthSignInUseCase,
    // Activity
    private readonly recordUserActivityUseCase: RecordUserActivityUseCase,
    private readonly flushUserActivityUseCase: FlushUserActivityUseCase
  ) {}

  // ── Sign-up & sign-in ─────────────────────────────────────────────────────

  async signUp(command: RegisterUserCommand): Promise<RegisterResult> {
    return this.registerUserUseCase.execute(command);
  }

  async signIn(command: SignInCommand): Promise<SignInResult> {
    return this.signInUseCase.execute(command);
  }

  // ── OTP ───────────────────────────────────────────────────────────────────

  async verifyOtp(command: VerifyOtpCommand): Promise<SessionResult> {
    return this.verifyOtpUseCase.execute(command);
  }

  async resendOtp(command: ResendOtpCommand): Promise<OtpSentResult> {
    return this.resendOtpUseCase.execute(command);
  }

  // ── Password ──────────────────────────────────────────────────────────────

  async forgetPassword(command: ForgetPasswordCommand): Promise<OtpSentResult> {
    return this.forgetPasswordUseCase.execute(command);
  }

  async resetPassword(command: ResetPasswordCommand): Promise<void> {
    return this.resetPasswordUseCase.execute(command);
  }

  async changePassword(command: ChangePasswordCommand): Promise<void> {
    return this.changePasswordUseCase.execute(command);
  }

  // ── Session ───────────────────────────────────────────────────────────────

  async refreshToken(command: RefreshTokenCommand): Promise<Tokens> {
    return this.refreshTokenUseCase.execute(command);
  }

  async logoutAll(command: LogoutAllDevicesCommand): Promise<void> {
    return this.logoutAllDevicesUseCase.execute(command);
  }

  // ── OAuth ─────────────────────────────────────────────────────────────────

  async oAuthSignIn(command: OAuthSignInCommand): Promise<SessionResult> {
    return this.oAuthSignInUseCase.execute(command);
  }

  // ── Activity ──────────────────────────────────────────────────────────────

  async recordActivity(command: RecordUserActivityCommand): Promise<void> {
    return this.recordUserActivityUseCase.execute(command);
  }

  /**
   * Save pending "last seen" times from the activity cache (`UserActivityPort`) to the user store
   * (`UserRepositoryPort.updateLastActivityAt`); no direct cache or DB access here or in the use case.
   * Called by the scheduled job; returns `flushed`/`failed` counts, or `skipped: true`
   * when tracking is disabled or another instance is already flushing.
   */
  async flushUserActivity(): Promise<FlushUserActivityResult> {
    return this.flushUserActivityUseCase.execute();
  }
}
