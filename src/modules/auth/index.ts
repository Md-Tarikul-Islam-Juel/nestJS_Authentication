/**
 * Auth module — PUBLIC API.
 * Other modules import ONLY from here ('modules/auth'), never from auth internals.
 */
export { AuthModule } from './auth.module';
export { AccessTokenGuard } from './interface/guards/access-token.guard';
export { CurrentUser } from './interface/decorators/current-user.decorator';
export type { AuthUser } from './application/types/auth-user.type';
