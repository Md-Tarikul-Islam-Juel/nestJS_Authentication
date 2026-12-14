import {createParamDecorator, type ExecutionContext} from '@nestjs/common';
import type {AuthUser} from '../../application/types/auth-user.type';

/**
 * Injects the authenticated user (JWT payload set by AccessTokenGuard).
 * Usage: `@UseGuards(AccessTokenGuard) handler(@CurrentUser() user: AuthUser)`
 */
export const CurrentUser = createParamDecorator((_data: unknown, ctx: ExecutionContext): AuthUser => {
  return ctx.switchToHttp().getRequest().user as AuthUser;
});
