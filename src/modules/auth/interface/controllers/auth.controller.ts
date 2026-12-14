import {Body, Controller, Get, Header, HttpCode, HttpStatus, Post, UseGuards, UseInterceptors} from '@nestjs/common';
import {AuthGuard} from '@nestjs/passport';
import {ApiTags} from '@nestjs/swagger';
import {ApiDoc} from '../../../../common/swagger/decorators';
import {API_VERSIONS} from '../../../../common/version/version.constants';
import {AUTH_ROUTES} from '../../../_shared/constants';
import {AuthService} from '../../application/services/auth.service';
import type {AuthUser, OAuthUser} from '../../application/types';
import {CurrentUser} from '../decorators/current-user.decorator';
import {ChangePasswordDto, ForgetPasswordDto, ResendDto, SigninDto, SignupDto, VerificationDto} from '../dto/request';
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

/** Access-token payload; `isForgetPassword` is set for tokens issued by the forget-password OTP flow. */
type PasswordResetUser = AuthUser & {isForgetPassword?: boolean};


/**
 * Thin HTTP adapter: validate DTO, attach auth context, delegate to the application service.
 * Handlers return only the success shape. Failures are thrown as DomainErrors and rendered by the
 * global ProblemDetailsFilter; their bodies are documented per status code in `authSwagger`.
 */
@ApiTags('Auth')
@Controller({path: AUTH_ROUTES.BASE, version: [API_VERSIONS.V1, API_VERSIONS.V2]})
@UseInterceptors(TrackLastActivityInterceptor)
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  // ── Registration & sign-in ────────────────────────────────────────────────

  @Post(AUTH_ROUTES.SIGNUP)
  @HttpCode(HttpStatus.CREATED)
  @ApiDoc(authSwagger.signup)
  signup(@Body() dto: SignupDto): Promise<SignupSuccessResponseDto> {
    return this.authService.signup(dto);
  }

  @Post(AUTH_ROUTES.SIGNIN)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.signin)
  signin(@Body() dto: SigninDto): Promise<SigninSuccessResponseDto> {
    return this.authService.signin(dto);
  }

  // ── OTP ───────────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.VERIFY_OTP)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.verificationOtp)
  verificationOtp(@Body() dto: VerificationDto): Promise<SigninSuccessResponseDto> {
    return this.authService.verificationOtp(dto);
  }

  @Post(AUTH_ROUTES.RESEND_OTP)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.resend)
  resend(@Body() dto: ResendDto): Promise<ResendSuccessResponseDto> {
    return this.authService.resend(dto);
  }

  // ── Password ──────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.FORGET_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.forgetPassword)
  forgetPassword(@Body() dto: ForgetPasswordDto): Promise<ForgetPasswordSuccessResponseDto> {
    return this.authService.forgetPassword(dto);
  }

  @Post(AUTH_ROUTES.CHANGE_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenGuard)
  @ApiDoc(authSwagger.changePassword)
  changePassword(@Body() dto: ChangePasswordDto, @CurrentUser() user: PasswordResetUser): Promise<ChangePasswordSuccessResponseDto> {
    return this.authService.changePassword(dto, user, user.isForgetPassword ?? false);
  }

  // ── Session ───────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.REFRESH_TOKEN)
  @HttpCode(HttpStatus.OK)
  @UseGuards(RefreshTokenGuard)
  @Header('Cache-Control', 'no-store')
  @ApiDoc(authSwagger.refreshToken)
  refreshToken(@CurrentUser() user: AuthUser): Promise<RefreshTokenSuccessResponseDto> {
    return this.authService.refreshToken(user);
  }

  @Post(AUTH_ROUTES.LOGOUT_ALL)
  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenGuard)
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
  @ApiDoc(authSwagger.googleAuthRedirect)
  googleAuthRedirect(@CurrentUser() oAuthUser: OAuthUser): Promise<SigninSuccessResponseDto> {
    return this.authService.oAuthSignin(oAuthUser);
  }

  @Get(AUTH_ROUTES.FACEBOOK)
  @UseGuards(AuthGuard('facebook'))
  @ApiDoc(authSwagger.facebookAuth)
  facebookAuth(): void {}

  @Get(AUTH_ROUTES.FACEBOOK_CALLBACK)
  @UseGuards(AuthGuard('facebook'))
  @ApiDoc(authSwagger.facebookAuthRedirect)
  facebookAuthRedirect(@CurrentUser() oAuthUser: OAuthUser): Promise<SigninSuccessResponseDto> {
    return this.authService.oAuthSignin(oAuthUser);
  }
}
