import {Controller, Get, HttpCode, HttpStatus, Post, UseGuards} from '@nestjs/common';
import {ApiBearerAuth, ApiTags} from '@nestjs/swagger';
import {CSRF_TOKEN_TTL_SECONDS, CsrfGuard} from '../../../../common/guards/csrf.guard';
import {ApiDoc} from '../../../../common/swagger/decorators';
import type {AuthUser} from '../../application/types';
import {CurrentUser} from '../decorators/current-user.decorator';
import {AccessTokenGuard} from '../guards/access-token.guard';
import {csrfSwagger} from '../swagger/csrf.swagger';

/**
 * CSRF token management for authenticated users.
 *
 * Client usage:
 * 1. Call `GET /security/csrf-token` after login.
 * 2. Keep the token in memory (not localStorage).
 * 3. Send it in the `X-CSRF-Token` header on every state-changing request.
 */
@ApiTags('Security')
@ApiBearerAuth()
@UseGuards(AccessTokenGuard)
@Controller('security')
export class CsrfController {
  constructor(private readonly csrfGuard: CsrfGuard) {}

  @Get('csrf-token')
  @ApiDoc(csrfSwagger.getCsrfToken)
  async getCsrfToken(@CurrentUser() user: AuthUser): Promise<{csrfToken: string; expiresIn: number}> {
    const csrfToken = await this.csrfGuard.generateToken(user.id);
    return {csrfToken, expiresIn: CSRF_TOKEN_TTL_SECONDS};
  }

  /** Revoke the user's CSRF token (called on logout). State-changing, so POST, never GET. */
  @Post('csrf-token/revoke')
  @HttpCode(HttpStatus.OK)
  @ApiDoc(csrfSwagger.revokeCsrfToken)
  async revokeCsrfToken(@CurrentUser() user: AuthUser): Promise<{success: boolean}> {
    await this.csrfGuard.revokeToken(user.id);
    return {success: true};
  }
}
