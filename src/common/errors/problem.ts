/**
 * RFC 9457 Problem Details (obsoletes RFC 7807, same shape).
 * Every error response of the API uses this body with `Content-Type: application/problem+json`.
 */
export const PROBLEM_CONTENT_TYPE = 'application/problem+json';

const PROBLEM_TYPE_BASE_URI = 'https://api.example.com/problems';

export interface ProblemFieldError {
  /** Request field the error refers to (dot path for nested fields). */
  field?: string;
  message: string;
}

export interface ProblemDetails {
  /** URI identifying the problem type; stable per `code`. */
  type: string;
  /** Short summary of the problem type. */
  title: string;
  /** HTTP status code. */
  status: number;
  /** Explanation of this occurrence (user-safe). */
  detail: string;
  /** The request path. */
  instance: string;
  /** Extension: machine-readable error code from ERROR_CODES. */
  code: string;
  /** Extension: correlates the response with server logs (X-Request-Id). */
  traceId: string;
  /** Extension: per-field validation errors. */
  errors?: ProblemFieldError[];
}

export function problemTypeFor(code: string): string {
  return `${PROBLEM_TYPE_BASE_URI}/${code.toLowerCase().replace(/_/g, '-')}`;
}

export function buildProblem(input: Omit<ProblemDetails, 'type'>): ProblemDetails {
  const {errors, ...rest} = input;
  return {
    type: problemTypeFor(input.code),
    ...rest,
    ...(errors && errors.length > 0 ? {errors} : {})
  };
}
