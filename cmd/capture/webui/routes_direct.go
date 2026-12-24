//go:build !appstore

package webui

func registerEditionRoutes(mux routeRegistrar, s *Server) {
	mux.HandleFunc("/api/dbs", s.handleDatabaseInfo)
	mux.HandleFunc("/api/dbs/status", s.handleDatabaseStatus)
	mux.HandleFunc("/api/dbs/geoip", s.handleGeoProviders)
	mux.HandleFunc("/api/dbs/update", s.handleUpdateDatabases)
	mux.HandleFunc("/api/dbs/update/progress", s.handleDatabaseDownloadProgress)
	mux.HandleFunc("/api/dpi", s.handleDPIInfo)
	mux.HandleFunc("/api/dpi/preferences", s.handleDPIPreferences)
	s.handleAPI(mux, "/api/yara/status", s.handleYaraStatus)
	s.handleAPI(mux, "/api/yara/rules", s.handleYaraRules)
	s.handleAPI(mux, "/api/yara/rules/upload", s.handleUploadYaraRule)
	s.handleAPI(mux, "/api/yara/rules/", s.handleYaraRuleRouter)
	s.handleAPI(mux, "/api/yara/scan", s.handleYaraScan)
	s.handleAPI(mux, "/api/yara/scan-file", s.handleYaraScanFile)
	mux.HandleFunc("/api/service-probes", s.handleServiceProbes)
	mux.HandleFunc("/api/service-probes/", s.handleServiceProbeRouter)
	mux.HandleFunc("/api/service-probes/test", s.handleTestServiceProbe)
	mux.HandleFunc("/api/service-probes/export", s.handleExportServiceProbes)
	mux.HandleFunc("/api/service-probes/import", s.handleImportServiceProbes)
	mux.HandleFunc("/api/service-signatures", s.handleServiceSignatures)
	mux.HandleFunc("/api/service-signatures/status", s.handleServiceSignatureStatus)
	mux.HandleFunc("/api/service-signatures/user", s.handleUserServiceSignatures)
	mux.HandleFunc("/api/service-signatures/test", s.handleTestServiceSignature)
	if s.runtimeConfig == nil || !s.runtimeConfig.DisableInjectionAPI {
		mux.HandleFunc("/api/injection-rules", s.handleInjectionRules)
		mux.HandleFunc("/api/injection-rules/", s.handleInjectionRule)
		mux.HandleFunc("/api/injection-events", s.handleInjectionEvents)
		mux.HandleFunc("/api/injection-events/clear", s.handleInjectionEventsManage)
		mux.HandleFunc("/api/injection-stats", s.handleInjectionStats)
		mux.HandleFunc("/api/injection-actions", s.handleInjectionActions)
	}
	mux.HandleFunc("/api/network-interfaces", s.handleNetworkInterfaces)
	mux.HandleFunc("GET /api/live-capture/interfaces", s.handleLiveInterfaces)
	mux.HandleFunc("/api/stop-capture", s.handleStopCapture)
}
