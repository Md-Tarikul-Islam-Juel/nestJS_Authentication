import {applyDecorators} from '@nestjs/common';
import {type HttpStatus, type Type} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiBody,
  ApiCreatedResponse,
  ApiExtraModels,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
  ApiResponse,
  getSchemaPath
} from '@nestjs/swagger';
import {PROBLEM_CONTENT_TYPE} from '../../errors/problem';
import {ProblemDetailsDto} from '../problem-details.dto';

/** An error response; its body is always RFC 9457 Problem Details. */
export interface ApiDocResponse {
  status: HttpStatus;
  description: string;
}

export interface ApiDocOptions {
  summary: string;
  description?: string;
  /** Route requires `Authorization: Bearer <token>`; shows the lock icon in Swagger UI. */
  bearerAuth?: boolean;
  body?: Type<unknown>;
  okResponse?: {
    description: string;
    type?: Type<unknown>;
  };
  createdResponse?: {
    description: string;
    type?: Type<unknown>;
  };
  /** 204: success without a body (e.g. DELETE, password change). */
  noContentResponse?: {
    description: string;
  };
  responses?: ApiDocResponse[];
}

export function ApiDoc(options: ApiDocOptions): MethodDecorator {
  const decorators: MethodDecorator[] = [
    ApiExtraModels(ProblemDetailsDto),
    ApiOperation({
      summary: options.summary,
      description: options.description
    })
  ];

  if (options.bearerAuth) {
    decorators.push(ApiBearerAuth());
  }

  if (options.body) {
    decorators.push(ApiBody({type: options.body}));
  }

  if (options.createdResponse) {
    decorators.push(
      ApiCreatedResponse({
        description: options.createdResponse.description,
        type: options.createdResponse.type
      })
    );
  } else if (options.noContentResponse) {
    decorators.push(ApiNoContentResponse({description: options.noContentResponse.description}));
  } else if (options.okResponse) {
    decorators.push(
      ApiOkResponse({
        description: options.okResponse.description,
        type: options.okResponse.type
      })
    );
  }

  if (options.responses) {
    for (const response of options.responses) {
      decorators.push(
        ApiResponse({
          status: response.status,
          description: response.description,
          content: {[PROBLEM_CONTENT_TYPE]: {schema: {$ref: getSchemaPath(ProblemDetailsDto)}}}
        })
      );
    }
  }

  return applyDecorators(...decorators);
}
