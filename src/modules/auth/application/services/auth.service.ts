import {Injectable} from '@nestjs/common';
import {ChangePasswordCommand} from '../commands/change-password.command';
import {ForgetPasswordCommand} from '../commands/forget-password.command';
import {LogoutAllDevicesCommand} from '../commands/logout-all-devices.command';
import {OAuthSignInCommand} from '../commands/oauth-sign-in.command';
import {RefreshTokenCommand} from '../commands/refresh-token.command';
import {RegisterUserCommand} from '../commands/register-user.command';
import {ResendOtpCommand} from '../commands/resend-otp.command';
import {ResetPasswordCommand} from '../commands/reset-password.command';
import {SignInCommand} from '../commands/sign-in.command';
import {VerifyOtpCommand} from '../commands/verify-otp.command';
import type {ChangePasswordInput, EmailInput, ResetPasswordInput, SignInInput, SignupInput, VerifyOtpInput} from '../types/auth-inputs.type';
import type {LogoutResult, OtpSentResult, PasswordUpdatedResult, RefreshTokenResult, SignInResult, SignupResult} from '../types/auth-results.type';
import type {OAuthUser} from '../types/auth.types';
import type {AuthUser} from '../types/auth-user.type';
import {ChangePasswordUseCase} from '../use-cases/change-password.use-case';
import {ForgetPasswordUseCase} from '../use-cases/forget-password.use-case';
import {LogoutAllDevicesUseCase} from '../use-cases/logout-all-devices.use-case';
import {OAuthSignInUseCase} from '../use-cases/oauth-sign-in.use-case';
import {RefreshTokenUseCase} from '../use-cases/refresh-token.use-case';
import {RegisterUserUseCase} from '../use-cases/register-user.use-case';
import {ResendOtpUseCase} from '../use-cases/resend-otp.use-case';
import {ResetPasswordUseCase} from '../use-cases/reset-password.use-case';
import {SignInUseCase} from '../use-cases/sign-in.use-case';
import {VerifyOtpUseCase} from '../use-cases/verify-otp.use-case';

/**
 * Thin facade used by the controller: build a command from the input, run one use case, return its result.
 * No business logic here; it lives in the use cases.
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
    private readonly oAuthSignInUseCase: OAuthSignInUseCase
  ) {}

  // ── Sign-up & sign-in ─────────────────────────────────────────────────────

  async signUp(input: SignupInput): Promise<SignupResult> {
    const command = RegisterUserCommand.fromInput(input);
    return this.registerUserUseCase.execute(command);
  }

  async signIn(input: SignInInput): Promise<SignInResult> {
    const command = SignInCommand.fromInput(input);
    return this.signInUseCase.execute(command);
  }

  // ── OTP ───────────────────────────────────────────────────────────────────

  async verifyOtp(input: VerifyOtpInput): Promise<SignInResult> {
    const command = VerifyOtpCommand.fromInput(input);
    return this.verifyOtpUseCase.execute(command);
  }

  async resendOtp(input: EmailInput): Promise<OtpSentResult> {
    const command = ResendOtpCommand.fromInput(input);
    return this.resendOtpUseCase.execute(command);
  }

  // ── Password ──────────────────────────────────────────────────────────────

  async forgetPassword(input: EmailInput): Promise<OtpSentResult> {
    const command = ForgetPasswordCommand.fromInput(input);
    return this.forgetPasswordUseCase.execute(command);
  }

  async resetPassword(input: ResetPasswordInput): Promise<PasswordUpdatedResult> {
    const command = ResetPasswordCommand.fromInput(input);
    return this.resetPasswordUseCase.execute(command);
  }

  async changePassword(input: ChangePasswordInput, user: AuthUser): Promise<PasswordUpdatedResult> {
    const command = ChangePasswordCommand.fromInput(input, user.id);
    return this.changePasswordUseCase.execute(command);
  }

  // ── Session ───────────────────────────────────────────────────────────────

  async refreshToken(user: AuthUser): Promise<RefreshTokenResult> {
    const command = RefreshTokenCommand.fromRequest(user);
    return this.refreshTokenUseCase.execute(command);
  }

  async logoutAll(user: AuthUser): Promise<LogoutResult> {
    const command = LogoutAllDevicesCommand.forUser(user.id);
    return this.logoutAllDevicesUseCase.execute(command);
  }

  // ── OAuth ─────────────────────────────────────────────────────────────────

  async oAuthSignIn(input: OAuthUser): Promise<SignInResult> {
    const command = OAuthSignInCommand.fromUser(input);
    return this.oAuthSignInUseCase.execute(command);
  }
}
