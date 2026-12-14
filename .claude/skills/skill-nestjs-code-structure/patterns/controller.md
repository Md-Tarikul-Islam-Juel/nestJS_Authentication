---
name: controller
description: Controller patterns - REST endpoints, guards for NestJS Clean Architecture
---

# Controller Pattern

Controllers handle HTTP requests - thin layer that delegates to services.


## Basic Controller

```typescript
// interface/http/auth.controller.ts
import { API_VERSIONS } from '../../../../common/version/version.constants';
import { AUTH_ROUTES } from '../../../_shared/constants';
import { ApiDoc } from '../../../../common/swagger/decorators';
import { authSwagger } from '../swagger';

@ApiTags('Auth')
@Controller({
  path: AUTH_ROUTES.BASE,
  version: [API_VERSIONS.V1, API_VERSIONS.V2],
})
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @HttpCode(HttpStatus.CREATED)
  @Post(AUTH_ROUTES.SIGNUP)
  @Version(API_VERSIONS.V1)
  @ApiDoc(authSwagger.signup)
  async signup(@Body() dto: SignupDto): Promise<SignupResponseUserDto> {
    // 1. Extract & Transform: DTO -> Command
    const command = RegisterUserCommand.fromDto(dto);
    
    // 2. Delegate: Service executes business logic and returns a Domain Entity
    const user = await this.authService.signup(command);
    
    // 3. Map: Domain Entity -> Response DTO
    return UserMapper.toSignupResponse(user);
  }

  @HttpCode(HttpStatus.OK)
  @Get(AUTH_ROUTES.GET_ME)
  @Version(API_VERSIONS.V1)
  @UseGuards(AccessTokenStrategy)
  @ApiDoc(authSwagger.getMe)
  async getMe(@Req() req: Request & { user: TokenPayload }): Promise<UserResponse> {
    // 1. Extract & Transform: Context -> Command (Even for simple reads, use a Command/Query object)
    const command = new GetUserCommand(BigInt(req.user.id));
    
    // 2. Delegate
    const user = await this.authService.getUserById(command);
    
    // 3. Map
    return UserMapper.toResponse(user);
  }

  @HttpCode(HttpStatus.OK)
  @Delete(AUTH_ROUTES.DELETE_ME)
  @Version(API_VERSIONS.V1)
  @UseGuards(AccessTokenStrategy)
  @ApiDoc(authSwagger.deleteMe)
  async deleteMe(
    @Req() req: Request & { user: TokenPayload },
  ): Promise<{ success: boolean; message: string }> {
    const command = new DeleteUserCommand(BigInt(req.user.id));
    await this.authService.deleteUser(command);
    return { success: true, message: 'User deleted successfully' };
  }
  
  @HttpCode(HttpStatus.OK)
  @Patch(AUTH_ROUTES.UPDATE_ME)
  @Version(API_VERSIONS.V1)
  @UseGuards(AccessTokenStrategy)
  @ApiDoc(authSwagger.updateMe)
  async updateMe(
    @Req() req: Request & { user: TokenPayload },
    @Body() dto: UpdateUserDto,
  ): Promise<UserResponse> {
    // 1. Extract & Transform: DTO + Context -> Command
    const command = UpdateUserCommand.fromDto(dto, BigInt(req.user.id));

    // 2. Delegate
    const user = await this.authService.updateUser(command);

    // 3. Map: Domain Entity -> Response DTO
    return UserMapper.toResponse(user);
  }
}
```

## Best Practices

1. **Extract & Transform** - Get data from request & wrap into a pure `Command`
2. **Validate** - Basic validation via DTOs at the HTTP boundary
3. **Delegate to Service ONLY** - Controllers must *only* interact with Services. **NEVER** inject or call a UseCase or Repository directly from a Controller.
4. **Map & Return** - Use a `Mapper` to format the Service's Entity into a Response DTO
5. **Routing Constants** - Use constants (e.g., `AUTH_ROUTES.SIGNUP`) instead of hardcoded magic strings.
6. **API Versioning** - Always include the `@Version()` decorator for backwards compatibility.
7. **Swagger Documentation** - Centralize swagger definitions and apply them using custom decorators like `@ApiDoc()`.
8. **No Business Logic** - Never implement business logic here
9. **Thin Controllers** - Keep controllers minimal
10. **Use Guards** - For authentication/authorization
11. **Proper Status Codes** - Always explicitly define `@HttpCode()`.
12. **Exception Filters** - Handle errors globally

## Paginated Response Pattern

For endpoints that return paginated data, always use mappers and return the standardized structure:

```typescript
// In controller method
const result = await this.someService.getPaginatedData(params);
const meta = PaginationHelper.createMeta(page, limit, result.total);

return {
  data: EntityMapper.toResponseList(result.data),
  pagination: meta,
};
```



## Do's and Don'ts

| Do                                     | Don't                             |
| -------------------------------------- | --------------------------------- |
| ✅ Use DTOs for validation             | ❌ Skip validation                |
| ✅ Create Commands from DTOs           | ❌ Pass DTOs deep into the Service |
| ✅ Delegate ONLY to Services           | ❌ Call UseCases or Repositories directly |
| ✅ Use Mappers to return DTOs          | ❌ Return raw Entities to the client |
| ✅ Use routing constants (`ROUTES.*`)  | ❌ Hardcode route strings         |
| ✅ Use `@Version()` & `@ApiDoc()`      | ❌ Clutter controllers with raw Swagger |
| ✅ Use proper HTTP status codes        | ❌ Use wrong status codes         |
| ✅ Use `204` for successful deletion   | ❌ Return body on DELETE          |
| ✅ Use `PartialType` DTOs for PATCH    | ❌ Over-post with full DTO on PATCH |
| ✅ Handle errors with exception filter | ❌ Catch errors manually          |
| ✅ Keep controllers thin               | ❌ Make controllers do everything |
