package packet

func seedConnectionTor(c *connection) {
	record := *c.Connection
	record.Sni = c.sni
	record.TorLikeCertificateSHA256 = conf.TorCertificates.Match(&record)
	record.Applications = nil
	for app := range c.applications {
		record.Applications = append(record.Applications, app)
	}
	conf.TorCertificates.Seed(&record)
}
