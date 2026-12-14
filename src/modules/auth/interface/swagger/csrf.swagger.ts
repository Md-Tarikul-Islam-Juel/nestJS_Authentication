import { HttpStatus } from '@nestjs/common';
import { ApiDocOptions } from '../../../../common/swagger/decorators';
import { CsrfTokenResponseDto } from '../dto/response/auth-response.dto';

/**
 * OpenAPI documentation for CsrfController endpoints.
 */
export const csrfSwagger = {
  getCsrfToken: {
    summary: 'Get CSRF token',
    description:
      'Generates a CSRF token for the authenticated user. Include this token in the X-CSRF-Token header for all POST/PUT/PATCH/DELETE requests.',
    okResponse: {description: 'CSRF token generated successfully', type: CsrfTokenResponseDto},
    responses: [{status: HttpStatus.UNAUTHORIZED, description: 'Unauthorized - Invalid or missing access token'}]
  },

  revokeCsrfToken: {
    summary: 'Revoke CSRF token',
    description: 'Revokes the current CSRF token. Typically called during logout.',
    okResponse: {description: 'CSRF token revoked successfully'}
  }
} satisfies Record<string, ApiDocOptions>;
