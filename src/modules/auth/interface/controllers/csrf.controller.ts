import { Controller, Get, Req, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { Request } from 'express';
import { AccessTokenStrategy } from '../../../../common/auth/strategies/access-token.strategy';
import { CsrfGuard } from '../../../../common/guards/csrf.guard';
import { ApiDoc } from '../../../../common/swagger/decorators';
import { csrfSwagger } from '../swagger/csrf.swagger';

/**
 * CSRF Token Controller
 * 
 * Provides endpoints for CSRF token management
 */
@ApiTags('Security')
@Controller('security')
export class CsrfController {
    constructor(private readonly csrfGuard: CsrfGuard) { }

    /**
     * Get CSRF token for authenticated user
     * 
     * Usage:
     * 1. Call this endpoint after login
     * 2. Store token in memory (not localStorage)
     * 3. Include token in X-CSRF-Token header for all state-changing requests
     */
    @Get('csrf-token')
    @UseGuards(AccessTokenStrategy)
    @ApiBearerAuth()
    @ApiDoc(csrfSwagger.getCsrfToken)
    async getCsrfToken(@Req() req: Request): Promise<{
        csrfToken: string;
        expiresIn: number;
    }> {
        const userId = (req as any).user.id;
        const csrfToken = await this.csrfGuard.generateToken(userId);

        return {
            csrfToken,
            expiresIn: 3600, // 1 hour
        };
    }

    /**
     * Revoke CSRF token (called on logout)
     */
    @Get('csrf-token/revoke')
    @UseGuards(AccessTokenStrategy)
    @ApiBearerAuth()
    @ApiDoc(csrfSwagger.revokeCsrfToken)
    async revokeCsrfToken(@Req() req: Request): Promise<{ success: boolean }> {
        const userId = (req as any).user.id;
        await this.csrfGuard.revokeToken(userId);

        return { success: true };
    }
}
