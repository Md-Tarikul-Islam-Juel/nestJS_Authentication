# Circular Dependency Resolution Guide — NestJS

## 1. Detection — How to Identify Circular Dependencies

### Error Signatures You Will See in Terminal

When a circular dependency exists, NestJS throws one of these errors at startup. Match the error you see to understand what type of cycle you have:

**Error 1 — Module-level cycle (most common):**
```
[Nest] ERROR  Nest cannot create the OrderModule instance.
The module at index [0] of the OrderModule "imports" array is undefined.

Potential causes:
- A circular dependency between modules. Use forwardRef() to avoid it.
```
> **What this means:** `OrderModule` imports another module (e.g. `UserModule`) that also imports `OrderModule` back. The `undefined` happens because JavaScript hasn't finished evaluating the file yet when the circular import hits.

**Error 2 — Provider-level cycle:**
```
[Nest] ERROR  Nest can't resolve dependencies of the OrderService (?).
Please make sure that the argument "UserService" at index [0]
is available in the OrderModule context.
```
> **What this means:** `OrderService` injects `UserService`, but `UserService` also injects `OrderService`. Both constructors need the other to exist first — deadlock.

**Error 3 — Silent `undefined` import (hardest to debug):**
```
TypeError: Cannot read properties of undefined (reading 'prototype')
    at ...
```
> **What this means:** A barrel file (`index.ts`) re-exports caused a hidden circular import. The imported class is `undefined` because the file hasn't been fully evaluated yet. No clear NestJS error — just a raw JS crash.

**Error 4 — Runtime `undefined` provider:**
```
[Nest] ERROR  Nest can't resolve dependencies of the UserService (?).
Please make sure that the argument dependency at index [0]
is available in the UserModule context.

Potential causes:
- A circular dependency between modules.
```
> **What this means:** NestJS cannot even read the class name of the injected dependency. The token resolved to `undefined` due to a circular import at the file level.

---

### Step-by-Step Diagnosis (Do This When You Hit the Error)

#### Step 1: Identify the broken module from the error

Read the error message. NestJS always tells you which module or service failed:

```
Nest cannot create the OrderModule instance.
                       ^^^^^^^^^^^
                       This is your starting point.
```

Open that module file: `src/modules/order/order.module.ts`

#### Step 2: List all imports of that module

```typescript
// src/modules/order/order.module.ts
@Module({
  imports: [
    UserModule,      // ← Does UserModule also import OrderModule?
    ProductModule,   // ← Does ProductModule also import OrderModule?
  ],
  providers: [OrderService],
})
export class OrderModule {}
```

Write down: `OrderModule → UserModule`, `OrderModule → ProductModule`

#### Step 3: Check each imported module for a back-reference

Open each imported module and search for the original module name:

```typescript
// src/modules/user/user.module.ts
@Module({
  imports: [
    OrderModule,  // ← FOUND IT. This creates: OrderModule → UserModule → OrderModule
  ],
  providers: [UserService],
})
export class UserModule {}
```

**You found the cycle:** `OrderModule → UserModule → OrderModule`

#### Step 4: Check for hidden cycles via barrel files

If Step 3 finds nothing, check for indirect cycles through `index.ts` files:

```typescript
// src/modules/user/index.ts
export * from './user.module';
export * from './user.service';
export * from './entities/user.entity';  // ← Does user.entity.ts import from order/?
```

```typescript
// src/modules/user/entities/user.entity.ts
import { OrderEntity } from '../../order/entities/order.entity';
//                          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
//                          This import pulls in the entire order/ module tree
//                          If order/index.ts re-exports OrderModule, you get a cycle
```

**Rule:** Never import from another module's `index.ts`. Always import the specific file.

```typescript
// ❌ BAD — pulls entire module tree through barrel
import { OrderEntity } from '../../order';

// ✅ GOOD — imports only the specific file needed
import { OrderEntity } from '../../order/entities/order.entity';
```

#### Step 5: Use `madge` for automated detection

When manual tracing gets complex (3+ modules in the chain), use `madge`:

```bash
# Install as dev dependency
npm install -D madge

# Find all circular dependencies in src/
npx madge --circular --extensions ts src/

# Example output:
# ✖ Found 2 circular dependencies!
#   1) src/modules/order/order.module.ts → src/modules/user/user.module.ts → src/modules/order/order.module.ts
#   2) src/modules/order/order.service.ts → src/modules/user/user.service.ts → src/modules/order/order.service.ts

# Generate a visual dependency graph (requires Graphviz: sudo apt install graphviz)
npx madge --image dependency-graph.png --extensions ts src/
```

#### Step 6: Confirm the fix

After applying a resolution strategy (see Section 3), verify:

```bash
# App starts without errors
npm run start:dev

# No circular dependencies remain
npx madge --circular --extensions ts src/
# ✔ No circular dependency found!
```

---

## 2. Common Circular Dependency Patterns

### Pattern A: Direct Module Cycle

```
ModuleA imports ModuleB
ModuleB imports ModuleA
```

### Pattern B: Transitive Cycle

```
ModuleA → ModuleB → ModuleC → ModuleA
```

### Pattern C: Provider-Level Cycle

```
ServiceA injects ServiceB
ServiceB injects ServiceA
```

### Pattern D: Barrel File Cycle

```typescript
// module-a/index.ts re-exports everything
// module-b/index.ts re-exports everything
// Importing from index creates hidden cycles
```

---

## 3. Resolution Strategies

### Strategy 1: `forwardRef()` — Quick Fix (Use Sparingly)

Use `forwardRef()` when you need a temporary fix or the cycle is unavoidable.

**Module-Level:**
```typescript
// module-a.module.ts
@Module({
  imports: [forwardRef(() => ModuleBModule)],
  providers: [ServiceA],
  exports: [ServiceA],
})
export class ModuleAModule {}

// module-b.module.ts
@Module({
  imports: [forwardRef(() => ModuleAModule)],
  providers: [ServiceB],
  exports: [ServiceB],
})
export class ModuleBModule {}
```

**Provider-Level:**
```typescript
@Injectable()
export class ServiceA {
  constructor(
    @Inject(forwardRef(() => ServiceB))
    private readonly serviceB: ServiceB,
  ) {}
}

@Injectable()
export class ServiceB {
  constructor(
    @Inject(forwardRef(() => ServiceA))
    private readonly serviceA: ServiceA,
  ) {}
}
```

> ⚠️ **Warning**: `forwardRef()` is a band-aid, not a cure. It masks architectural problems and should be refactored away when possible.

---

### Strategy 2: Extract Shared Module (Recommended)

Move the shared dependency into a new module that both can import.

**Before (Circular):**
```
UserModule ↔ OrderModule
```

**After (Resolved):**
```
SharedUserOrderModule
    ↑           ↑
UserModule   OrderModule
```

```typescript
// shared-user-order.module.ts
@Module({
  providers: [SharedService],
  exports: [SharedService],
})
export class SharedUserOrderModule {}

// user.module.ts
@Module({
  imports: [SharedUserOrderModule],  // No more OrderModule import
})
export class UserModule {}

// order.module.ts
@Module({
  imports: [SharedUserOrderModule],  // No more UserModule import
})
export class OrderModule {}
```

---

### Strategy 3: Event-Based Decoupling (Best for Cross-Domain)

Use NestJS `EventEmitter2` to decouple modules that don't need synchronous communication.

```bash
npm install @nestjs/event-emitter
```

```typescript
// app.module.ts
import { EventEmitterModule } from '@nestjs/event-emitter';

@Module({
  imports: [EventEmitterModule.forRoot()],
})
export class AppModule {}

// order.service.ts — Emitter (no UserModule import needed)
@Injectable()
export class OrderService {
  constructor(private eventEmitter: EventEmitter2) {}

  async createOrder(dto: CreateOrderDto) {
    const order = await this.orderRepo.create(dto);
    this.eventEmitter.emit('order.created', new OrderCreatedEvent(order));
    return order;
  }
}

// user.service.ts — Listener (no OrderModule import needed)
@Injectable()
export class UserListener {
  @OnEvent('order.created')
  handleOrderCreated(event: OrderCreatedEvent) {
    // Update user stats, send notification, etc.
  }
}
```

---

### Strategy 4: Interface-Based Decoupling (Clean Architecture)

Define a port (interface) in the domain layer and inject by token.

```typescript
// domain/ports/i-user-lookup.port.ts
export interface IUserLookupPort {
  findById(id: bigint): Promise<UserEntity | null>;
}

export const USER_LOOKUP_PORT = Symbol('USER_LOOKUP_PORT');
```

```typescript
// order.module.ts — Consumes the port (no UserModule import)
@Module({
  providers: [
    {
      provide: USER_LOOKUP_PORT,
      useExisting: UserService,  // Provided via global or shared module
    },
  ],
})
export class OrderModule {}

// order.service.ts
@Injectable()
export class OrderService {
  constructor(
    @Inject(USER_LOOKUP_PORT)
    private readonly userLookup: IUserLookupPort,
  ) {}
}
```

---

### Strategy 5: Lazy Module Loading (NestJS 10+)

```typescript
@Injectable()
export class OrderService {
  constructor(private moduleRef: ModuleRef) {}

  async getUser(userId: bigint) {
    const { UserService } = await import('../user/user.service');
    const userService = this.moduleRef.get(UserService, { strict: false });
    return userService.findById(userId);
  }
}
```

> ⚠️ Use sparingly — loses compile-time type safety.

---

## 4. Prevention Checklist

| Practice | Description |
|----------|-------------|
| **Single Responsibility Modules** | Each module should own one bounded context |
| **Avoid barrel re-exports across modules** | Don't import from another module's `index.ts` |
| **Depend on abstractions** | Use ports/interfaces, not concrete services |
| **Event-driven for side effects** | Cross-domain side effects → events, not direct calls |
| **Run `madge` in CI** | Catch circular dependencies before they merge |
| **Module dependency diagram** | Maintain a visual module graph in docs |

### CI Integration

```yaml
# .github/workflows/ci.yml
- name: Check circular dependencies
  run: npx madge --circular --extensions ts src/
```

---

## 5. Decision Matrix

| Scenario | Recommended Strategy |
|----------|---------------------|
| Quick prototype / spike | `forwardRef()` |
| Shared utility logic | Extract Shared Module |
| Cross-domain side effects | Event-Based Decoupling |
| Clean Architecture project | Interface-Based (Ports) |
| Rarely-used heavy dependency | Lazy Module Loading |
| Two services in same module | Refactor to remove cycle |

---

## 6. Anti-Patterns to Avoid

1. **`forwardRef()` everywhere** — Signals broken architecture
2. **God modules** — One module importing 15+ other modules
3. **Cross-layer imports** — Infrastructure importing from Presentation
4. **Barrel file chains** — `index.ts` → `index.ts` → `index.ts` creates hidden cycles
5. **Circular entity references without lazy loading** — TypeORM/Prisma relation cycles
