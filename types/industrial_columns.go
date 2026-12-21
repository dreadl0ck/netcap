package types

import "strconv"

func formatInt(n int) string { return strconv.Itoa(n) }

func otColumns(fields []string) []string {
	if fields[len(fields)-1] == "CommunityID" {
		return filter(beforeCommunity(fields, "Decoded"))
	}
	return filter(append(fields[:len(fields):len(fields)], "Decoded"))
}

func beforeCommunity(row []string, value string) []string {
	i := len(row) - 1
	return append(row[:i:i], value, row[i])
}

func otCommunityRow(row []string, details *OTDetails) []string {
	return filter(beforeCommunity(row, otJSONField(details)))
}

func otRow(row []string, details *OTDetails) []string {
	return filter(append(row, otJSONField(details)))
}

// Keep the legacy metric labels: omit the capture timestamp and the new
// assembly columns, but keep the trailing CommunityID.
func legacyOTLabels(row []string, added int) []string {
	end := len(row) - 1 - added
	return append(row[1:end:end], row[len(row)-1])
}
