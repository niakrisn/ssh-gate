package main

import "regexp"

type policyRuleSpec struct{ mark, table, pref uint32 }

var vpnInterfacePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)
