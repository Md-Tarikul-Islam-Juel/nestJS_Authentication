import {Body, Controller, Get, Header, HttpCode, HttpStatus, Post, UseGuards, UseInterceptors} from '@nestjs/common';
import {AuthGuard} from '@nestjs/passport';
import {ApiTags} from '@nestjs/swagger';
import {ApiDoc} from '../../../../common/swagger/decorators';
import {API_VERSIONS} from '../../../../common/version/version.constants';
import {AUTH_ROUTES} from '../../../_shared/constants';
import {AuthService} from '../../application/services/auth.service';
import {LogoutService} from '../../application/services/logout.service';
import type {AuthUser, OAuthUser} from '../../application/types';
import {CurrentUser} from '../decorators/current-user.decorator';
import {ChangePasswordDto, ForgetPasswordDto, ResendDto, SigninDto, SignupDto, VerificationDto} from '../dto/request';
import {
  ChangePasswordErrorResponseDto,
  ChangePasswordSuccessResponseDto,
  ChangePasswordUnverifiedResponseDto,
  ForgetPasswordErrorResponseDto,
  ForgetPasswordSuccessResponseDto,
  RefreshTokenSuccessResponseDto,
  ResendErrorResponseDto,
  ResendSuccessResponseDto,
  SigninSuccessResponseDto,
  SigninUnauthorizedResponseDto,
  SigninUserUnverifiedResponseDto,
  SignupSuccessResponseDto,
  SignupUserAlreadyExistResponseDto,
  VerificationErrorResponseDto
} from '../dto/response';
import {AccessTokenGuard} from '../guards/access-token.guard';
import {RefreshTokenGuard} from '../guards/refresh-token.guard';
import {TrackLastActivityInterceptor} from '../interceptors/track-last-activity.interceptor';
import {authSwagger} from '../swagger/auth.swagger';

/** Access-token payload; `isForgetPassword` is set for tokens issued by the forget-password OTP flow. */
type PasswordResetUser = AuthUser & {isForgetPassword?: boolean};

type SigninResponse = SigninSuccessResponseDto | SigninUnauthorizedResponseDto | SigninUserUnverifiedResponseDto;
type ChangePasswordResponse = ChangePasswordSuccessResponseDto | ChangePasswordErrorResponseDto | ChangePasswordUnverifiedResponseDto;

/**
 * Thin HTTP adapter: validate DTO, attach auth context, delegate to the application service.
 * No business logic and no try/catch here; errors are formatted by the global ProblemDetailsFilter.
 */
@ApiTags('Auth')
@Controller({path: AUTH_ROUTES.BASE, version: [API_VERSIONS.V1, API_VERSIONS.V2]})
@UseInterceptors(TrackLastActivityInterceptor)
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly logoutService: LogoutService
  ) {}

  // ── Registration & sign-in ────────────────────────────────────────────────

  @Post(AUTH_ROUTES.SIGNUP)
  @HttpCode(HttpStatus.CREATED)
  @ApiDoc(authSwagger.signup)
  signup(@Body() dto: SignupDto): Promise<SignupSuccessResponseDto | SignupUserAlreadyExistResponseDto> {
    return this.authService.signup(dto);
  }

  @Post(AUTH_ROUTES.SIGNIN)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.signin)
  signin(@Body() dto: SigninDto): Promise<SigninResponse> {
    return this.authService.signin(dto);
  }

  // ── OTP ───────────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.VERIFY_OTP)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.verificationOtp)
  verificationOtp(@Body() dto: VerificationDto): Promise<SigninSuccessResponseDto | VerificationErrorResponseDto> {
    return this.authService.verificationOtp(dto);
  }

  @Post(AUTH_ROUTES.RESEND_OTP)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.resend)
  resend(@Body() dto: ResendDto): Promise<ResendSuccessResponseDto | ResendErrorResponseDto> {
    return this.authService.resend(dto);
  }

  // ── Password ──────────────────────────────────────────────────────────────

  @Post(AUTH_ROUTES.FORGET_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(authSwagger.forgetPassword)
  forgetPassword(@Body() dto: ForgetPasswordDto): Promise<ForgetPasswordSuccessResponseDto | ForgetPasswordErrorResponseDto> {
    return this.authService.forgetPassword(dto);
  }

  @Post(AUTH_ROUTES.CHANGE_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenGuard)
  @ApiDoc(authSwagger.changePassword)
  changePassword(@Body() dto: ChangePasswordDto, @CurrentUser() user: PasswordResetUser): Promise<ChangePasswordResponse> {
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
  async logout(@CurrentUser() user: AuthUser): Promise<{success: boolean; message: string}> {
    const message = await this.logoutService.logoutFromAllDevices(user.id);
    return {success: true, message};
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
