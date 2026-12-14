# Flight Recorder — fix-redx-dispatch

**Pipeline:** `/command-nestjs-dev-pipeline`
**Status:** In Progress
**Started:** 2026-07-27

## Current State
- RedX dispatch reaches the RedX API (`https://openapi.redx.com.bd/v1.0.0-beta/parcel`)
- Auth succeeds (JWT token from `API_ACCESS_TOKEN` credential)
- RedX API returns HTTP 400 — invalid payload
- No default store synced for RedX config (`736944484784275456`)
- `delivery_area_id` defaults to 0 — likely required by RedX

## Nodes Completed
- N0: Orchestrator ✓
