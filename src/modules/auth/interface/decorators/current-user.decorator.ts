import {createParamDecorator, type ExecutionContext} from '@nestjs/common';
import type {AuthUser} from '../../application/types/auth-user.type';

/**
 * Injects the authenticated user (JWT payload set by AccessTokenGuard).
 * Usage: `@UseGuards(AccessTokenGuard) handler(@CurrentUser() user: AuthUser)`
 */
export const CurrentUser = createParamDecorator((_data: unknown, ctx: ExecutionContext): AuthUser => {
  const user = ctx.switchToHttp().getRequest<{user: AuthUser & {id?: string | number}}>().user;
  // Tokens issued before Snowflake ids carry a numeric id; normalize to the decimal-string form.
  // (OAuth callbacks put a provider profile without `id` here — leave it untouched.)
  return user.id === undefined ? user : {...user, id: String(user.id)};
});
