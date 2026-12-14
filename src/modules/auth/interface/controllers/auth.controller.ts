import {Body, Controller, Get, HttpCode, HttpStatus, Post, Req, UnauthorizedException, UseGuards, UseInterceptors} from '@nestjs/common';
import {AuthGuard} from '@nestjs/passport';
import {ApiTags} from '@nestjs/swagger';
import {Request} from 'express';
import {AccessTokenStrategy} from '../../../../common/auth/strategies/access-token.strategy';
import {RefreshTokenStrategy} from '../../../../common/auth/strategies/refresh-token.strategy';
import {ApiDoc} from '../../../../common/swagger/decorators';
import {API_VERSIONS} from '../../../../common/version/version.constants';
import {AUTH_ROUTES} from '../../../_shared/constants';
import {AuthService} from '../../application/services/auth.service';
import {LogoutService} from '../../application/services/logout.service';
import type {TokenPayload} from '../../domain/ports/jwt-service.port';
import {ChangePasswordDto, ForgetPasswordDto, ResendDto, SigninDto, SignupDto, VerificationDto} from '../dto/request/auth-request.dto';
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
} from '../dto/response/auth-response.dto';
import {TrackLastActivityInterceptor} from '../interceptors/track-last-activity.interceptor';
import {authSwagger} from '../swagger/auth.swagger';

@ApiTags('Auth')
@Controller({
  path: AUTH_ROUTES.BASE,
  version: [API_VERSIONS.V1, API_VERSIONS.V2]
})
@UseInterceptors(TrackLastActivityInterceptor)
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly logoutService: LogoutService
  ) {}

  @HttpCode(HttpStatus.CREATED)
  @Post(AUTH_ROUTES.SIGNUP)
  @ApiDoc(authSwagger.signup)
  async signup(@Body() signupData: SignupDto): Promise<SignupSuccessResponseDto | SignupUserAlreadyExistResponseDto> {
    return this.authService.signup(signupData);
  }

  @HttpCode(HttpStatus.OK)
  @Post(AUTH_ROUTES.SIGNIN)
  @ApiDoc(authSwagger.signin)
  async signin(@Body() signinData: SigninDto): Promise<SigninSuccessResponseDto | SigninUnauthorizedResponseDto | SigninUserUnverifiedResponseDto> {
    return await this.authService.signin(signinData);
  }

  @HttpCode(HttpStatus.OK)
  @Post(AUTH_ROUTES.VERIFY_OTP)
  @ApiDoc(authSwagger.verificationOtp)
  async verificationOtp(@Body() verificationData: VerificationDto): Promise<SigninSuccessResponseDto | VerificationErrorResponseDto> {
    return await this.authService.verificationOtp(verificationData);
  }

  @HttpCode(HttpStatus.OK)
  @Post(AUTH_ROUTES.RESEND_OTP)
  @ApiDoc(authSwagger.resend)
  async resend(@Body() resendData: ResendDto): Promise<ResendSuccessResponseDto | ResendErrorResponseDto> {
    return await this.authService.resend(resendData);
  }

  @HttpCode(HttpStatus.OK)
  @Post(AUTH_ROUTES.FORGET_PASSWORD)
  @ApiDoc(authSwagger.forgetPassword)
  async forgetPassword(@Body() forgetPasswordData: ForgetPasswordDto): Promise<ForgetPasswordSuccessResponseDto | ForgetPasswordErrorResponseDto> {
    return await this.authService.forgetPassword(forgetPasswordData);
  }

  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenStrategy)
  @Post(AUTH_ROUTES.CHANGE_PASSWORD)
  @ApiDoc(authSwagger.changePassword)
  async changePassword(
    @Body() changePasswordData: ChangePasswordDto,
    @Req() req: Request & {user: TokenPayload & {isForgetPassword?: boolean}}
  ): Promise<ChangePasswordSuccessResponseDto | ChangePasswordErrorResponseDto | ChangePasswordUnverifiedResponseDto> {
    // Create application DTO from interface DTO and request context
    const appChangePasswordDto: ChangePasswordDto & {userId: number; email: string; isForgetPassword: boolean} = {
      ...changePasswordData,
      userId: req.user.id,
      email: req.user.email,
      isForgetPassword: req.user.isForgetPassword || false
    };
    const appResponse = await this.authService.changePassword(appChangePasswordDto);
    // Convert application response to interface DTO
    return {
      success: appResponse.success,
      message: appResponse.message
    };
  }

  @UseGuards(RefreshTokenStrategy)
  @HttpCode(HttpStatus.OK)
  @Post(AUTH_ROUTES.REFRESH_TOKEN)
  @ApiDoc(authSwagger.refreshToken)
  async refreshToken(@Req() req: Request & {user: TokenPayload}): Promise<RefreshTokenSuccessResponseDto> {
    // Explicitly instruct caches not to store auth responses
    (req.res as any)?.setHeader?.('Cache-Control', 'no-store');
    const appResponse = await this.authService.refreshToken(req);
    // Convert application response to interface DTO
    return {
      success: appResponse.success,
      message: appResponse.message,
      tokens: appResponse.tokens
    };
  }

  @Get(AUTH_ROUTES.GOOGLE)
  @UseGuards(AuthGuard('google'))
  @ApiDoc(authSwagger.googleAuth)
  async googleAuth(): Promise<void> {}

  @Get(AUTH_ROUTES.GOOGLE_CALLBACK)
  @UseGuards(AuthGuard('google'))
  @ApiDoc(authSwagger.googleAuthRedirect)
  async googleAuthRedirect(@Req() req: Request & {user: any}): Promise<SigninSuccessResponseDto> {
    const appResponse = await this.authService.oAuthSignin(req.user);
    // Convert application response to interface DTO
    return {
      success: appResponse.success,
      message: appResponse.message,
      tokens: appResponse.tokens,
      data: appResponse.data,
      mfa: appResponse.mfa
    };
  }

  @Get(AUTH_ROUTES.FACEBOOK)
  @UseGuards(AuthGuard('facebook'))
  @ApiDoc(authSwagger.facebookAuth)
  async facebookAuth(): Promise<void> {}

  @Get(AUTH_ROUTES.FACEBOOK_CALLBACK)
  @UseGuards(AuthGuard('facebook'))
  @ApiDoc(authSwagger.facebookAuthRedirect)
  async facebookAuthRedirect(@Req() req: Request & {user: any}): Promise<SigninSuccessResponseDto> {
    const appResponse = await this.authService.oAuthSignin(req.user);
    // Convert application response to interface DTO
    return {
      success: appResponse.success,
      message: appResponse.message,
      tokens: appResponse.tokens,
      data: appResponse.data,
      mfa: appResponse.mfa
    };
  }

  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenStrategy)
  @Post(AUTH_ROUTES.LOGOUT_ALL)
  @ApiDoc(authSwagger.logout)
  async logout(@Req() req: Request & {user: TokenPayload}): Promise<{success: boolean; message: string}> {
    const user = req.user;

    if (!user || !user.id) {
      throw new UnauthorizedException('User not authenticated');
    }

    const userId = user.id;
    const message = await this.logoutService.logoutFromAllDevices(userId);

    return {
      success: true,
      message: message
    };
  }
}
