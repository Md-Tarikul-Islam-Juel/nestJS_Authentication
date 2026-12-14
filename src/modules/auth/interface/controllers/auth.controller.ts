import {Body, Controller, Get, Header, HttpCode, HttpStatus, Post, UseGuards, UseInterceptors} from '@nestjs/common';
import {AuthGuard} from '@nestjs/passport';
import {Throttle} from '@nestjs/throttler';
import {ApiTags} from '@nestjs/swagger';
import {ApiDoc} from '@common/swagger/decorators';
import {API_VERSIONS} from '@common/version/version.constants';
import {AUTH_ROUTES} from '@modules/_shared/constants';
import {AuthService} from '../../application/services/auth.service';
import type {AuthUser, OAuthUser} from '../../application/types';
import {CurrentUser} from '../decorators/current-user.decorator';
import {ChangePasswordDto, ForgetPasswordDto, ResendDto, ResetPasswordDto, SigninDto, SignupDto, VerificationDto} from '../dto/request';
import {
  ChangePasswordSuccessResponseDto,
  ForgetPasswordSuccessResponseDto,
  LogoutResponseDto,
  RefreshTokenSuccessResponseDto,
  ResendSuccessResponseDto,
  SigninSuccessResponseDto,
  SignupSuccessResponseDto
} from '../dto/response';
import {AccessTokenGuard} from '../guards/access-token.guard';
import {RefreshTokenGuard} from '../guards/refresh-token.guard';
import {TrackLastActivityInterceptor} from '../interceptors/track-last-activity.interceptor';
import {authSwagger} from '../swagger/auth.swagger';

/**
 * Per-route limits (per client IP) for unauthenticated, brute-forceable endpoints.
 * They sit on top of the global throttler and the `/auth` adaptive limiter in main.ts.
 */
const STRICT_LIMIT = {default: {limit: 5, ttl: 60_000}};
const OTP_SEND_LIMIT = {default: {limit: 3, ttl: 60_000}};

/** Every response that carries tokens must not be stored by browsers or proxies. */
const NO_STORE = ['Cache-Control', 'no-store'] as const;

/**
 * Thin HTTP adapter: validate DTO, attach auth context, delegate to the application service.
 * Handlers return only the success shape. Failures are thrown as DomainErrors and rendered by the
 * global ProblemDetailsFilter; their bodies are documented per status code in `authSwagger`.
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
  signup(@Body() dto: SignupDto): Promise<SignupSuccessResponseDto> {
    return this.authService.signUp(dto);
  }

  @Post(AUTH_ROUTES.SIGNIN)
  @HttpCode(HttpStatus.OK)
  @Throttle(STRICT_LIMIT)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.signin)
  signin(@Body() dto: SigninDto): Promise<SigninSuccessResponseDto> {
    return this.authService.signIn(dto);
  }

  // ── OTP ───────────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.VERIFY_OTP)
  @HttpCode(HttpStatus.OK)
  @Throttle(STRICT_LIMIT)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.verificationOtp)
  verificationOtp(@Body() dto: VerificationDto): Promise<SigninSuccessResponseDto> {
    return this.authService.verifyOtp(dto);
  }

  @Post(AUTH_ROUTES.RESEND_OTP)
  @HttpCode(HttpStatus.OK)
  @Throttle(OTP_SEND_LIMIT)
  @ApiDoc(authSwagger.resend)
  resend(@Body() dto: ResendDto): Promise<ResendSuccessResponseDto> {
    return this.authService.resendOtp(dto);
  }

  // ── Password ──────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.FORGET_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @Throttle(OTP_SEND_LIMIT)
  @ApiDoc(authSwagger.forgetPassword)
  forgetPassword(@Body() dto: ForgetPasswordDto): Promise<ForgetPasswordSuccessResponseDto> {
    return this.authService.forgetPassword(dto);
  }

  @Post(AUTH_ROUTES.RESET_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @Throttle(STRICT_LIMIT)
  @ApiDoc(authSwagger.resetPassword)
  resetPassword(@Body() dto: ResetPasswordDto): Promise<ChangePasswordSuccessResponseDto> {
    return this.authService.resetPassword(dto);
  }

  @Post(AUTH_ROUTES.CHANGE_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @ApiDoc(authSwagger.changePassword)
  changePassword(@Body() dto: ChangePasswordDto, @CurrentUser() user: AuthUser): Promise<ChangePasswordSuccessResponseDto> {
    return this.authService.changePassword(dto, user);
  }

  // ── Session ───────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.REFRESH_TOKEN)
  @HttpCode(HttpStatus.OK)
  @UseGuards(RefreshTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.refreshToken)
  refreshToken(@CurrentUser() user: AuthUser): Promise<RefreshTokenSuccessResponseDto> {
    return this.authService.refreshToken(user);
  }

  @Post(AUTH_ROUTES.LOGOUT_ALL)
  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @ApiDoc(authSwagger.logout)
  logout(@CurrentUser() user: AuthUser): Promise<LogoutResponseDto> {
    return this.authService.logoutAll(user);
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
  googleAuthRedirect(@CurrentUser() oAuthUser: OAuthUser): Promise<SigninSuccessResponseDto> {
    return this.authService.oAuthSignIn(oAuthUser);
  }

  @Get(AUTH_ROUTES.FACEBOOK)
  @UseGuards(AuthGuard('facebook'))
  @ApiDoc(authSwagger.facebookAuth)
  facebookAuth(): void {}

  @Get(AUTH_ROUTES.FACEBOOK_CALLBACK)
  @UseGuards(AuthGuard('facebook'))
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.facebookAuthRedirect)
  facebookAuthRedirect(@CurrentUser() oAuthUser: OAuthUser): Promise<SigninSuccessResponseDto> {
    return this.authService.oAuthSignIn(oAuthUser);
  }
}
