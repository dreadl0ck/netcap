# ECharts in Netcap

`DataChart.tsx` loads display data through `lib/api.ts`. Inspect `format=display-v1` responses for `version: 1`, `kind`, `series` and localized `notes`. A 204 means no data. `/api/chart/data?format=json` is the MCP numeric series API and has different sampling rules.

`lib/chartRuntime.ts` registers ECharts modules before initialization. Keep registration inside the called functions: `netcap-ui` declares `sideEffects: false`. Maps use local `world.json`; 3D needs WebGL and the lazy `echarts-gl` chunk. No chart scripts are served from `/static/echarts/`.

After updating ECharts, run `pnpm install` in `cmd/capture/webui/frontend`, then `GOWORK=off go generate ./internal/chartreport` from the repository root. Include the generated `runtime.js` so Go builds can produce offline reports without Node. Run `make try-webui` and `make try-parity` before release.
