import {Injectable} from '@nestjs/common';
import {ChangePasswordCommand} from '../commands/change-password.command';
import {ForgetPasswordCommand} from '../commands/forget-password.command';
import {LogoutAllDevicesCommand} from '../commands/logout-all-devices.command';
import {OAuthSignInCommand} from '../commands/oauth-sign-in.command';
import {RefreshTokenCommand} from '../commands/refresh-token.command';
import {RegisterUserCommand} from '../commands/register-user.command';
import {ResendOtpCommand} from '../commands/resend-otp.command';
import {SignInCommand} from '../commands/sign-in.command';
import {VerifyOtpCommand} from '../commands/verify-otp.command';
import type {OAuthUser} from '../types/auth.types';
import type {AuthUser} from '../types/auth-user.type';
import {ChangePasswordUseCase} from '../use-cases/change-password.use-case';
import {ForgetPasswordUseCase} from '../use-cases/forget-password.use-case';
import {LogoutAllDevicesUseCase} from '../use-cases/logout-all-devices.use-case';
import {OAuthSignInUseCase} from '../use-cases/oauth-sign-in.use-case';
import {RefreshTokenUseCase} from '../use-cases/refresh-token.use-case';
import {RegisterUserUseCase} from '../use-cases/register-user.use-case';
import {ResendOtpUseCase} from '../use-cases/resend-otp.use-case';
import {SignInUseCase} from '../use-cases/sign-in.use-case';
import {VerifyOtpUseCase} from '../use-cases/verify-otp.use-case';
import type { ChangePasswordInput, EmailInput, SignInInput, SignupInput, VerifyOtpInput } from '../types/auth-inputs.type';
import type { ChangePasswordResult, LogoutResult, OtpSentResult, RefreshTokenResult, SignInResult, SignupResult } from '../types/auth-results.type';

@Injectable()
export class AuthService {
  constructor(
    private readonly registerUserUseCase: RegisterUserUseCase,
    private readonly signInUseCase: SignInUseCase,
    private readonly verifyOtpUseCase: VerifyOtpUseCase,
    private readonly resendOtpUseCase: ResendOtpUseCase,
    private readonly forgetPasswordUseCase: ForgetPasswordUseCase,
    private readonly changePasswordUseCase: ChangePasswordUseCase,
    private readonly refreshTokenUseCase: RefreshTokenUseCase,
    private readonly oAuthSignInUseCase: OAuthSignInUseCase,
    private readonly logoutAllDevicesUseCase: LogoutAllDevicesUseCase
  ) {}

  async signup(signupData: SignupInput): Promise<SignupResult> {
    const command = RegisterUserCommand.fromInput(signupData);
    return this.registerUserUseCase.execute(command);
  }

  async signin(signinData: SignInInput): Promise<SignInResult> {
    const command = SignInCommand.fromInput(signinData);
    return this.signInUseCase.execute(command);
  }

  async verificationOtp(verificationData: VerifyOtpInput): Promise<SignInResult> {
    const command = VerifyOtpCommand.fromInput(verificationData);
    return this.verifyOtpUseCase.execute(command);
  }

  async resend(resendData: EmailInput): Promise<OtpSentResult> {
    const command = ResendOtpCommand.fromInput(resendData);
    return this.resendOtpUseCase.execute(command);
  }

  async forgetPassword(forgetData: EmailInput): Promise<OtpSentResult> {
    const command = ForgetPasswordCommand.fromInput(forgetData);
    return this.forgetPasswordUseCase.execute(command);
  }

  async changePassword(input: ChangePasswordInput, user: AuthUser, isForgetPassword: boolean): Promise<ChangePasswordResult> {
    const command = ChangePasswordCommand.fromInput(input, user.id, user.email, isForgetPassword);
    return this.changePasswordUseCase.execute(command);
  }

  async refreshToken(user: AuthUser): Promise<RefreshTokenResult> {
    const command = RefreshTokenCommand.fromRequest(user);
    return this.refreshTokenUseCase.execute(command);
  }

  async logoutAll(user: AuthUser): Promise<LogoutResult> {
    return this.logoutAllDevicesUseCase.execute(LogoutAllDevicesCommand.forUser(user.id));
  }

  async oAuthSignin(oAuthUser: OAuthUser): Promise<SignInResult> {
    const command = OAuthSignInCommand.fromUser(oAuthUser);
    return this.oAuthSignInUseCase.execute(command);
  }
}
