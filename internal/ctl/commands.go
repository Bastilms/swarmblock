package ctl

import (
	"flag"
	"net/http"
)

// fixed adapts a behaviour without options to the command table.
func fixed(fn runFn) func(*flag.FlagSet) runFn {
	return func(*flag.FlagSet) runFn { return fn }
}

// commands is the command table. The help text is generated from it. Destructive commands ask first.
var commands = []command{
	{"zone list", "", "Lists the zones.", false, zoneList},
	{"zone create", "<zone>", "Creates a zone (admin@master); the default policy unless --policy is given.", false, zoneCreate},
	{"zone policy get", "<zone>", "Outputs the policy as JSON.", false, zonePolicyGet},
	{"zone policy set", "<zone> <file>", "Sets the policy from a JSON file.", true, zonePolicySet},
	{"zone dry-run", "<zone> <on|off>", "Switches the dry run of a zone on or off.", false, zoneDryRun},
	{"master dry-run", "<on|off>", "Switches the master dry run on or off (admin@master).", false, masterDryRun},

	{"client list", "", "Lists the clients of a zone (--zone).", false, clientList},
	{"client show", "<id>", "Shows one client with the latest enforcer report (--zone).", false, clientShow},
	{"client approve", "<id>", "Approves a waiting client (--zone).", false, clientApprove},
	{"client protect-address", "<id>", "Confirms the current address of an active client (--zone, --address).", false, clientProtectAddress},
	{"client suspend", "<id>", "Suspends a client (--zone).", false, clientAction(http.MethodPost, "/suspend", "suspended")},
	{"client unsuspend", "<id>", "Lifts the suspension of a client; it must be approved again (--zone).", false,
		clientAction(http.MethodPost, "/unsuspend", "unsuspended (pending approval)")},
	{"client remove", "<id>", "Removes a client (--zone).", true, clientAction(http.MethodDelete, "", "removed")},
	{"client dry-run", "<id> <on|off>", "Switches the dry run of a client on or off (--zone).", false, clientDryRun},
	{"token create", "", "Creates an enrollment token; only the token goes to stdout (--zone, --kind, --ttl).", false, tokenCreate},

	{"decision list", "", "Lists active decisions (--zone).", false, decisionList},
	{"decision block", "<target>", "Blocks an address or network manually (--zone, --ttl, --reason).", false, decisionBlock},
	{"decision allow", "<target>", "Allows an address or network manually (--zone, --ttl, --reason).", false, decisionAllow},
	{"decision remove", "<id>", "Removes a decision (--zone).", true, decisionRemove},

	{"allowlist get", "", "Shows an allowlist (--zone; without it the global list).", false, allowlistGet},
	{"allowlist set", "<file>", "Replaces an allowlist with the entries of a file; - is stdin (--zone, --reason).", true, allowlistSet},
	{"known-service list", "", "Shows the known services, their state and the pending difference.", false, knownServiceList},
	{"known-service confirm", "<name>", "Confirms the pending state of a known service (--hash).", false, knownServiceConfirm},
	{"stats", "", "Statistics of a zone (--zone).", false, zoneStats},
	{"audit", "", "Shows the audit log (admin; --limit, --before-id).", false, auditList},
	{"scenario set", "<file>", "Sends a TOML scenario source; the master signs it and sends it to all clients (admin@master).", true, scenarioSet},
	{"scenario show", "", "Shows the scenario package in force: version, issue time and scenario names.", false, scenarioShow},

	{"api-token list", "", "Lists API tokens (admin@master).", false, apiTokenList},
	{"api-token create", "", "Creates an API token; the token goes to stdout once (--name, --role, --scope, --ttl).", false, apiTokenCreate},
	{"api-token revoke", "<token-id>", "Revokes an API token (admin@master).", true, apiTokenRevoke},
	{"user list", "", "Lists panel users (admin@master).", false, userList},
	{"user create", "", "Creates a panel user; the TOTP secret is shown once (--name, --role, --scope, --password-file).", false, userCreate},
	{"user delete", "<name>", "Deletes a user including its sessions (admin@master).", true, userDelete},
	{"user disable", "<name>", "Disables a user and ends its sessions (admin@master).", false, fixed(userSetDisabled(true))},
	{"user enable", "<name>", "Enables a disabled user (admin@master).", false, fixed(userSetDisabled(false))},
	{"user totp-reset", "<name>", "Resets the TOTP secret of a user; the new one is shown once (admin@master).", true, userTOTPReset},

	{"peer list", "", "Lists the peers (master to master).", false, peerList},
	{"peer add", "<file>", "Previews a peer offer, asks to compare the fingerprints, then imports it (admin@master; --fingerprint for scripts, --disabled, settings).", false, peerAdd},
	{"peer export", "", "Prints this master's signed peer offer and its fingerprints.", false, peerExport},
	{"peer show", "<id>", "Shows a peer.", false, peerShow},
	{"peer update", "<id>", "Changes the settings of a peer (--endpoint, --tls-server-name, settings).", false, peerUpdate},
	{"peer remove", "<id>", "Removes a peer; its key goes onto the revocation list unless --keep-key.", true, peerRemove},
	{"peer disable", "<id>", "Deactivates a peer and disconnects its streams.", false, fixed(peerEnable(false))},
	{"peer enable", "<id>", "Activates a peer.", false, fixed(peerEnable(true))},
	{"peer withdraw", "<id>", "Emergency stop: withdraws all decisions adopted from this peer.", true, peerWithdraw},

	{"community status", "", "Shows candidates, canary/distributed decisions and disputes.", false, communityStatus},
	{"community join", "", "Joins an access master with a token file (--token-file, --send, --receive-mode, --accept-policy).", false, communityJoin},
	{"community leave", "", "Leaves the access master and deletes its credentials.", true, communityLeave},

	{"access list", "", "Lists the access accounts (identity masked).", false, accessList},
	{"access create", "", "Creates an access account (admin@master; --identity-file, --approve-banned).", false, accessCreate},
	{"access show", "<id>", "Shows an account with keys and counters, as JSON.", false, accessRaw(http.MethodGet, "")},
	{"access stats", "<id>", "Shows the counters of an account, as JSON.", false, accessRaw(http.MethodGet, "/stats")},
	{"access suspend", "<id>", "Suspends an account (admin@master).", false, accessPost("/suspend", "suspended")},
	{"access resume", "<id>", "Lifts the suspension of an account (admin@master).", false, accessPost("/resume", "resumed")},
	{"access remove", "<id>", "Removes an account (admin@master; --ban, --identity-file).", true, accessRemove},
	{"access set-identity", "<id> <identity-file>", "Sets the identity of a legacy account; - is stdin (admin@master).", false, accessSetIdentity},
	{"access unban", "<identity-file>", "Lifts the block entry of an address; - is stdin (admin@master).", true, accessUnban},
	{"access revoke-key", "<id> <key-id>", "Revokes a key of an account (admin@master).", true, accessRevokeKey},
	{"access token create", "<id>", "Issues an enrollment token of an account; the token goes to stdout (admin@master).", false, accessTokenCreate},
	{"access token invalidate", "<id>", "Invalidates all open tokens of an account (admin@master).", true, accessTokenInvalidate},
}
