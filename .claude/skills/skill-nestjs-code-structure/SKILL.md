---
name: nestjs-code-structure
description: Exact templates and responsibilities for each artifact in this NestJS Clean Architecture backend - controller, request/response DTO, swagger, service, command, use case, mapper, entity, value object, domain error, port, repository adapter, module wiring. Use when creating or restructuring any of them.
---

# Code Structure

**Flow**: `Controller (DTO → Command) → Service (facade) → UseCase (rules, ports, UoW) → Port ← Adapter (Prisma/Redis/SDK)`; result goes back up and is mapped to a Response DTO in the interface layer.

## Controller (`interface/controllers/<x>.controller.ts`)
```ts
@ApiTags('Users') @ApiBearerAuth()
@Controller({path: USER_ROUTES.BASE, version: '1'})
export class UsersController {
  constructor(private readonly users: UserService) {}

  @Post() @HttpCode(HttpStatus.CREATED) @ApiDoc(usersSwagger.create)
  @UseGuards(AccessTokenStrategy, OrgContextGuard, MembershipGuard, PermissionGuard)
  @RequirePermissions({resource: 'user', action: 'create'})
  async create(@Body() dto: CreateUserDto, @Req() req: AuthenticatedRequest): Promise<UserResponseDto> {
    const user = await this.users.create(CreateUserCommand.fromInput(dto, req.user.id));
    return UserMapper.toResponse(user);
  }
}
```
Only: validate (DTO), build command (+ auth context), call **service only** (never use cases/repos), map, explicit `@HttpCode`, route constants, swagger via `ApiDoc`, guards. No business logic, no try/catch.

## DTOs (`interface/dto/request|response/*.dto.ts`)
Request: class-validator on every field (`@IsString() @MaxLength(100)`, `@IsOptional()`, `@Type(() => Number)` for query numbers, `@ValidateNested() @Type(() => X)`), `!:` for required, `@ApiProperty({example})`. Response: plain classes with `@ApiProperty`, IDs `string`, no secrets. DTOs never imported by application/domain.

## Command (`application/commands/<verb-noun>.command.ts`)
```ts
export class CreateUserCommand {
  private constructor(public readonly email: string, public readonly name: string, public readonly actorId: bigint) {}
  static fromInput(input: CreateUserInput, actorId: bigint) { return new CreateUserCommand(input.email.trim().toLowerCase(), input.name, actorId); }
}
```
Immutable `readonly` fields, factory method, input typed by an application interface (`application/types/*-inputs.type.ts`) that the DTO satisfies structurally; merges auth context. No logic beyond normalization.

## Service (`application/services/<x>.service.ts`)
Thin facade per bounded context: receives commands, calls one use case per method, returns entities/results. No HTTP, no Prisma, no direct repository use (put even simple CRUD in a use case).

## Use case (`application/use-cases/<verb-noun>.use-case.ts`)
```ts
@Injectable()
export class CreateUserUseCase {
  constructor(@Inject(USER_REPOSITORY_PORT) private readonly users: UserRepositoryPort,
              @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort) {}
  async execute(cmd: CreateUserCommand): Promise<User> {
    if (await this.users.findByEmail(Email.create(cmd.email))) throw new EmailAlreadyExistsError();
    const user = User.create({id: nextSnowflakeId(), email: Email.create(cmd.email), name: cmd.name});
    return this.uow.withTransaction(tx => this.users.withTx(tx).save(user));
  }
}
```
One action each; inject ports by token; build entities (IDs here); throw domain errors; return domain entity or an application result type (`*-results.type.ts`), never DTOs.

## Mapper
- `application/mappers/<x>.mapper.ts`: `toResponse(entity | input)` → response shape; unwraps VOs (`email.getValue()`), bigint → string, null-safe defaults.
- `infrastructure/prisma/<x>.prisma.mapper.ts`: `toDomain(row)` / `toPersistence(entity)`; only place that sees Prisma types.

## Entity (`domain/entities/<x>.entity.ts`)
Rich, framework-free: constructor with `public readonly` fields, secrets `private` + getter, static `create()` for new instances (validates invariants), behavior methods (`isLocked()`, `markVerified()` returning a new instance or mutating via controlled methods — never public setters). Reconstructed only by the Prisma mapper.

## Value object (`domain/value-objects/<x>.vo.ts`)
```ts
export class Email {
  private constructor(private readonly value: string) {}
  static create(raw: string): Email { const v = raw.trim().toLowerCase(); if (!EMAIL_RE.test(v)) throw new InvalidEmailFormatError(raw); return new Email(v); }
  getValue() { return this.value; }  equals(o: Email) { return o.value === this.value; }
}
```
Immutable, self-validating in factory, synchronous and pure (no ports/IO), equality by value, operations return new instances.

## Domain error (`domain/errors/<condition>.error.ts`)
`class UserNotFoundError extends DomainError { constructor() { super('User not found', ERROR_CODES.USER_NOT_FOUND, 404); } }` — see `nestjs-error-handling`.

## Port (`domain/ports/<x>.repository.port.ts` | `<capability>.port.ts`)
Interface only, domain types only (entities, VOs, primitives, `TransactionHandle`), named by capability; token in `application/di-tokens.ts`: `export const USER_REPOSITORY_PORT = Symbol('UserRepositoryPort')`.

## Repository adapter (`infrastructure/prisma/<x>.repository.adapter.ts`)
Implements the port; queries in an abstract base taking `Prisma.TransactionClient`; `@Injectable() XRepositoryAdapter extends Base { constructor(p: PrismaService) { super(p); } }`; tx-scoped subclass returned by `withTx(tx)`. Always filters soft-deleted rows and tenant; maps via the Prisma mapper; no business rules; no `$transaction` (UoW owns transactions).

## Module wiring (`<context>.module.ts`)
```ts
providers: [UserService, CreateUserUseCase,
  {provide: USER_REPOSITORY_PORT, useClass: UserRepositoryAdapter},
  {provide: UNIT_OF_WORK_PORT, useClass: PrismaUnitOfWork}],
controllers: [UsersController], exports: [UserService]
```
Verify with `npm run build` and a boot (DI errors only show at runtime).
