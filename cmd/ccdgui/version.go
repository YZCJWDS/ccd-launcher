package main

// buildVersion is stamped at build time (-ldflags "-X main.buildVersion=...")
// so a packaged GUI wrapper can be traced back to the launcher release it was
// built for. A wrapper built without the flag stays "dev" and is rejected by
// the packaging check.
var buildVersion = "dev"
var buildCommit = "dev"
