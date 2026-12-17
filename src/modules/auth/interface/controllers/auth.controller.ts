import { ApiDoc } from '@common/swagger/decorators';
import { parseSnowflakeId } from '@common/utils/snowflake.util';
import { API_VERSIONS } from '@common/version/version.constants';
import { AUTH_ROUTES } from '@modules/_shared/constants';
import { Body, Controller, Get, Header, HttpCode, HttpStatus, Post, UseGuards, UseInterceptors } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { ApiTags } from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { ChangePasswordCommand } from '../../application/commands/change-password.command';
import { ForgetPasswordCommand } from '../../application/commands/forget-password.command';
import { LogoutAllDevicesCommand } from '../../application/commands/logout-all-devices.command';
import { OAuthSignInCommand } from '../../application/commands/oauth-sign-in.command';
import { RefreshTokenCommand } from '../../application/commands/refresh-token.command';
import { RegisterUserCommand } from '../../application/commands/register-user.command';
import { ResendOtpCommand } from '../../application/commands/resend-otp.command';
import { ResetPasswordCommand } from '../../application/commands/reset-password.command';
import { SignInCommand } from '../../application/commands/sign-in.command';
import { VerifyOtpCommand } from '../../application/commands/verify-otp.command';
import { UserMapper } from '../../application/mappers/user.mapper';
import { AuthService } from '../../application/services/auth.service';
import type { AuthUser, OAuthUser } from '../../application/types';
import { CurrentUser } from '../decorators/current-user.decorator';
import { ChangePasswordDto, ForgetPasswordDto, ResendDto, ResetPasswordDto, SigninDto, SignupDto, VerificationDto } from '../dto/request';
import { OtpSentResponseDto, RegisterResponseDto, SessionResponseDto, SignInResponseDto, TokensResponseDto } from '../dto/response';
import { AccessTokenGuard } from '../guards/access-token.guard';
import { RefreshTokenGuard } from '../guards/refresh-token.guard';
import { TrackLastActivityInterceptor } from '../interceptors/track-last-activity.interceptor';
import { authSwagger } from '../swagger/auth.swagger';

/**
 * Per-route limits (per client IP) for unauthenticated, brute-forceable endpoints.
 * They sit on top of the global throttler and the `/auth` adaptive limiter in main.ts.
 */
const STRICT_LIMIT = {default: {limit: 5, ttl: 60_000}};
const OTP_SEND_LIMIT = {default: {limit: 3, ttl: 60_000}};

/** Every response that carries tokens must not be stored by browsers or proxies. */
const NO_STORE = ['Cache-Control', 'no-store'] as const;

/**
 * Thin HTTP adapter: DTO (+ auth context) → Command → AuthService → Mapper → response DTO.
 * Failures are thrown as DomainErrors and rendered by the GlobalExceptionFilter as RFC 9457 Problem Details.
 */
@ApiTags('Auth')
@Controller({path: AUTH_ROUTES.BASE, version: [API_VERSIONS.V1, API_VERSIONS.V2]})
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  // ── Registration & sign-in ────────────────────────────────────────────────

  @Post(AUTH_ROUTES.SIGNUP)
  @HttpCode(HttpStatus.CREATED)
  @Throttle(STRICT_LIMIT)
  @ApiDoc(authSwagger.signup)
  async signup(@Body() dto: SignupDto): Promise<RegisterResponseDto> {
    const command = RegisterUserCommand.fromInput(dto);
    const result = await this.authService.signUp(command);
    return UserMapper.toRegister(result);
  }

  @Post(AUTH_ROUTES.SIGNIN)
  @HttpCode(HttpStatus.OK)
  @Throttle(STRICT_LIMIT)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.signin)
  async signin(@Body() dto: SigninDto): Promise<SignInResponseDto> {
    const command = SignInCommand.fromInput(dto);
    const result = await this.authService.signIn(command);
    return UserMapper.toSignIn(result);
  }

  // ── OTP ───────────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.VERIFY_OTP)
  @HttpCode(HttpStatus.OK)
  @Throttle(STRICT_LIMIT)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.verificationOtp)
  async verificationOtp(@Body() dto: VerificationDto): Promise<SessionResponseDto> {
    const command = VerifyOtpCommand.fromInput(dto);
    const result = await this.authService.verifyOtp(command);
    return UserMapper.toSession(result);
  }

  @Post(AUTH_ROUTES.RESEND_OTP)
  @HttpCode(HttpStatus.OK)
  @Throttle(OTP_SEND_LIMIT)
  @ApiDoc(authSwagger.resend)
  async resend(@Body() dto: ResendDto): Promise<OtpSentResponseDto> {
    const command = ResendOtpCommand.fromInput(dto);
    return this.authService.resendOtp(command);
  }

  // ── Password ──────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.FORGET_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @Throttle(OTP_SEND_LIMIT)
  @ApiDoc(authSwagger.forgetPassword)
  async forgetPassword(@Body() dto: ForgetPasswordDto): Promise<OtpSentResponseDto> {
    const command = ForgetPasswordCommand.fromInput(dto);
    return this.authService.forgetPassword(command);
  }

  @Post(AUTH_ROUTES.RESET_PASSWORD)
  @HttpCode(HttpStatus.NO_CONTENT)
  @Throttle(STRICT_LIMIT)
  @ApiDoc(authSwagger.resetPassword)
  async resetPassword(@Body() dto: ResetPasswordDto): Promise<void> {
    const command = ResetPasswordCommand.fromInput(dto);
    await this.authService.resetPassword(command);
  }

  @Post(AUTH_ROUTES.CHANGE_PASSWORD)
  @HttpCode(HttpStatus.NO_CONTENT)
  @UseGuards(AccessTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @ApiDoc(authSwagger.changePassword)
  async changePassword(@Body() dto: ChangePasswordDto, @CurrentUser() user: AuthUser): Promise<void> {
    const command = ChangePasswordCommand.fromInput(dto, parseSnowflakeId(user.id));
    await this.authService.changePassword(command);
  }

  // ── Session ───────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.REFRESH_TOKEN)
  @HttpCode(HttpStatus.OK)
  @UseGuards(RefreshTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.refreshToken)
  async refreshToken(@CurrentUser() user: AuthUser): Promise<TokensResponseDto> {
    const command = RefreshTokenCommand.fromInput(user);
    const tokens = await this.authService.refreshToken(command);
    return UserMapper.toTokens(tokens);
  }

  @Post(AUTH_ROUTES.LOGOUT_ALL)
  @HttpCode(HttpStatus.NO_CONTENT)
  @UseGuards(AccessTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @ApiDoc(authSwagger.logout)
  async logout(@CurrentUser() user: AuthUser): Promise<void> {
    const command = LogoutAllDevicesCommand.fromInput({userId: parseSnowflakeId(user.id)});
    await this.authService.logoutAll(command);
  }

  // ── OAuth (passport redirects on the entry routes; callbacks finish sign-in) ──

  @Get(AUTH_ROUTES.GOOGLE)
  @UseGuards(AuthGuard('google'))
  @ApiDoc(authSwagger.googleAuth)
  googleAuth(): void {}

  @Get(AUTH_ROUTES.GOOGLE_CALLBACK)
  @UseGuards(AuthGuard('google'))
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.googleAuthRedirect)
  async googleAuthRedirect(@CurrentUser() profile: OAuthUser): Promise<SessionResponseDto> {
    const result = await this.authService.oAuthSignIn(OAuthSignInCommand.fromInput(profile));
    return UserMapper.toSession(result);
  }

  @Get(AUTH_ROUTES.FACEBOOK)
  @UseGuards(AuthGuard('facebook'))
  @ApiDoc(authSwagger.facebookAuth)
  facebookAuth(): void {}

  @Get(AUTH_ROUTES.FACEBOOK_CALLBACK)
  @UseGuards(AuthGuard('facebook'))
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.facebookAuthRedirect)
  async facebookAuthRedirect(@CurrentUser() profile: OAuthUser): Promise<SessionResponseDto> {
    const result = await this.authService.oAuthSignIn(OAuthSignInCommand.fromInput(profile));
    return UserMapper.toSession(result);
  }
}
