# Commit Summary — Unified Courier Integration

## saas-backend

### Conventional Commit Message

```
feat(courier): add unified courier integration module for Pathao, RedX, Steadfast

- Add 6 Prisma enums (CourierProvider, CourierCredentialType, CourierLocationType,
  ShipmentReferenceType, ShipmentStatus, DispatchErrorCode)
- Add 12 Prisma models (CourierConfig, CourierCredential, CourierStore,
  CourierRateCard, CourierLocation, CourierServiceability, CourierShipment,
  CourierTrackingState, CourierTrackingEvent, CourierDispatchAttempt,
  CourierWebhookLog, CourierBalance)
- Implement Strategy Pattern with CourierProviderPort interface
- Add PathaoProvider (OAuth 2.0, order CRUD, tracking, pricing, locations)
- Add RedxProvider (API token, order CRUD, webhook, cancel, pricing)
- Add SteadfastProvider (API+Secret key, order CRUD, bulk, balance, returns)
- Add AES-256-GCM credential encryption service
- Add retry+backoff HTTP client with auth header masking
- Add 6 application services (orchestrator, credential, shipment, tracking,
  location, fee)
- Add 9 Prisma repository adapters with transaction support
- Add 3 REST controllers (CourierConfig, CourierWebhook, CourierShipment)
- Add 3 cron schedulers (token refresh, location sync, tracking poll)
- Add 2 data migration scripts (DeliveryPartner → CourierConfig + credentials)
- Add 4 unit test files (encryption, HTTP client, RedX, Steadfast providers)
- Add Swagger DTOs for shipment creation and fee estimation
- Add CourierModule with 35 providers registered
- Zero modifications to existing DeliveryPartner, Order, CourierState tables
- All courier tables decoupled from core domain (no FKs to Order/Business/Shop)

Co-Authored-By: Claude <noreply@anthropic.com>
```

## saas-frontend

### Conventional Commit Message

```
feat(courier): add unified courier UI with provider wizard, tracking, and dispatch

- Add 9 shared UI components (CourierLogo, CourierStatusBadge,
  CourierCapabilityChip, CourierCredentialField, CourierTimeline,
  CourierLocationPicker, EmptyState + specs)
- Rewrite create-delivery-partner-dialog as two-step provider wizard
  (Pathao/RedX/Steadfast cards with provider-specific forms, test connection)
- Add delivery-partner-detail page with tabbed navigation
  (Overview, Credentials, Stores, Webhook Logs)
- Add courier-store-manager component (card grid, sync, default toggle)
- Add order-courier-section component (provider picker, store selector,
  fee calculator with cache/fallback, dispatch toggle, weight validation)
- Add order-tracking-expand component (vertical timeline, auto-poll, EDD)
- Add shared courier animations (slideIn, fadeIn, staggerList, pulseRing)
- Add CourierErrorInterceptor (friendly HTTP error messages)
- Add OfflineInterceptor with OfflineService (navigator.onLine detection)
- Update DeliveryPartner entity with courier types (provider, capabilities,
  CourierStore, CourierTrackingEvent, CourierShipment)
- Update Order entity with courier shipment types
- Add delivery-partner detail route at /delivery-partners/:partnerId
- Fix logo resolution to use provider enum (remove fragile string matching)
- Add 8 component test files (Logo, StatusBadge, EmptyState,
  LocationPicker + 4 existing specs)

Co-Authored-By: Claude <noreply@anthropic.com>
```
