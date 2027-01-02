# Safety invariants

The rules this project has learned the hard way, one per entry, each with the test that enforces it and the place it is enforced. Nine betas of investigation logging
(5.68.0-beta.1 to -29) were reviewed to death one sequence at a time; what stayed true after each one is written down here so that the next change - and the next review - starts from
the list instead of rediscovering it.

**How to read an entry.** *Rule* is the sentence. *Established* is the Q that put it in force. *Enforced at* is the choke point: the one place every write or read of the thing passes
through (an invariant enforced on a list of callers is not enforced - see IDENT-001). *Tests* are the tests that fail when the rule breaks, written `path::Class`, `path::function` or
`path::Class::method`, relative to the repository root.

**How the registry stays true.** `tests/test_safety_invariants.py` parses this file with the standard library: every entry has an id, a rule, a Q and at least one test reference; every
reference resolves, by `ast`, to a class or function that exists in the tree; ids are unique and an id is never reused (a retired id moves to the last section). An entry with no automated
test is allowed only with a `(no automated test: <reason>)` line, and the test prints those so they stay visible. A new rule gets an entry in the same commit that adds its test; an
audit of a release (`docs/RELEASE_AUDIT.md`) starts by asking which ids the release touches.

## Investigation logging and the Kea host

### INV-001 - A temporary change to another machine is guaranteed by that machine's own dead-man timer
**Rule.** A change Jen makes to a Kea host that must not outlive a deadline (investigation logging's DEBUG level) is put back by the HOST - a root-owned timer holding its own record of the
original - never by the caller's bookkeeping. A daemon the host was armed for is never at DEBUG 55 more than 120 s past its deadline, whatever has happened to Jen.
**Established.** Q165.
**Enforced at.** `jen-kea-helper` (`investigation-arm`, `--self-restore`), armed by `investigation_logging.turn_on`. Since helper build 19 (Q212) the host keeps verifying AFTER a restore: until Jen forgets the session or its deadline + 15 minutes every tick asks again whether the file or the running daemon carries the marker and puts the logger back again when it does (an API write that lands over a restore: Kea has no compare-and-set) - since build 20 only the marker of the session the record is of (its deadline is the record's `until`; System boundaries test_19 on v7.0.0-beta.1 found build 19 taking a NEW session's marker out between Jen's file write and the arm, pinned by `TestWhatTheWalkFound` and `TestTheTickKeepsVerifying`); and Jen keeps out of the window in which that can happen (`investigation_logging.restore_window`, asked by `kea_api_config.apply`).
**Tests.**
- `tests/test_investigation_model.py::TestTheKeaHostKeepsTheDeadline` (the walk's I10, with Jen stopped, and the mutation check that goes red without the timer)
- `tests/test_investigation_model.py::TestTheApiWriteCannotLandOverTheHostsRestore` (the walk's API write and its fault - the host's restore landing between `config-hash-get` and `config-set` - and the mutation check that goes red without the window and the re-verification)
- `tests/test_investigation_model.py::TestTheWalkFindsTheBuild19Race` (the walk's I12 - a session Jen armed is intact before its own deadline - composed by `op_turn_on_again_inside_the_window` and the fault `tick_between_write_and_arm`, and the mutation check that goes red when the re-verify is build 19's)
- `tests/test_kea_helper_config_write.py::TestTheTickKeepsVerifying`
- `tests/test_kea_api_config.py::TestTheHostsDeadlineIsRespected`
- `tests/test_investigation_host.py::TestTurnOnNeedsTheHost`
- `tests/test_kea_helper_investigation.py::TestSelfRestore`
- `tests/system/test_boundaries.py::test_19_the_kea_host_puts_investigation_logging_back_with_jen_stopped_or_its_database_down_or_pointed_elsewhere`

### INV-002 - A daemon's state is observed, never inferred from a reply
**Rule.** Investigation logging's running state is read from the daemon (`config-get`), after every reload and restart. A reload whose reply was lost may have been applied; "the call
returned an error" is not "the daemon did not change".
**Established.** Q158.
**Enforced at.** `investigation_logging.observe` / `daemon_logger`.
**Tests.**
- `tests/test_investigation_logging.py::TestALostReloadReplyIsNotAFailure`
- `tests/kea_compat/test_log_levels.py::test_config_reload_applies_the_investigation_log_level_without_a_restart`

### INV-003 - An index entry is dropped only when the daemon was seen restored
**Rule.** The entry that remembers outstanding investigation state is dropped when the config file is restored AND the running daemon was SEEN restored; anything else keeps it, pending.
**Established.** Q158.
**Enforced at.** `investigation_logging._finish` (the one drop path).
**Tests.**
- `tests/test_investigation_logging.py::TestAnEntryIsDroppedOnlyWhenTheDaemonWasSeenRestored`
- `tests/test_investigation_model.py::TestTheWalk` (invariant I7)

### INV-004 - An unreadable or unavailable safety record is never evidence that nothing is outstanding
**Rule.** A record of investigation logging that cannot be read (malformed, or the settings table itself unavailable) does not say that no session exists: every reader refuses or
fails closed, nothing is written over it, and the old value is kept.
**Established.** Q159, Q160, Q161, Q164.
**Enforced at.** `investigation_logging._record` (`damaged`, `unavailable`).
**Tests.**
- `tests/test_investigation_logging.py::TestEveryReaderOfTheRecordHandlesDamaged`
- `tests/test_identity_guard.py::TestAnUnavailableSettingsReadIsNeverAnEmptyRecord`
- `tests/test_investigation_model.py::TestTheWalk` (invariants I2, I6, I9)

### INV-005 - A server with outstanding investigation state keeps its connection identity
**Rule.** While investigation state is outstanding for a Kea server, the settings that say which Kea Jen reaches for it (`api_url`, `ssh_host`, `ssh_user`, `kea_conf`) and the global
connection mode do not change, and nothing but investigation logging may erase, replace or DAMAGE its marker in the Kea config file: a candidate whose marker is absent, carries a different
restore object or deadline, or is malformed (`restore: {}`, a string, a list, not an object) is refused whenever the entry recorded a valid restore.
**Established.** Q162, Q164 (and the installer's `--configure` guard, Q165; the malformed-marker rows, Q167). Q283: a kea-dhcp6 file write is asked the same question (`guard_kea_write(server, cfg, "dhcp6")`, the session kept in the setting `investigation_logging6` since Q284, INV-024); before it, every kea-dhcp6 writer could erase a kea-dhcp6 marker.
**Enforced at.** `AppConfig._write_parser` (the config) and `kea_host.guard_kea_write` - the one definition of the marker question, called first by BOTH writers of a Kea configuration, `kea_host.apply_config` (the file) and `kea_api_config.apply` (the daemon's own API, Q212); `install.sh _guard_endpoint_changes` for the installer.
**Tests.**
- `tests/test_identity_guard.py::TestTheConfigWriterRefusesAnIdentityChange`
- `tests/test_kea_api_config.py::TestTheMarkerIsRefusedOverTheApi`
- `tests/test_identity_guard.py::TestTheKeaFileWriterRefusesToEraseTheMarker`
- `tests/test_investigation_host.py::TestTheElevenRowsOfTheCandidateMarker`
- `tests/test_install_endpoint_guard.py::TestTheInstallerRefusesAnEndpointChangeWithoutTheFlag`
- `tests/test_investigation_model.py::TestTheWalk` (invariants I4, I8)
- `tests/test_q283_k.py::TestTheGuardAsksAboutKeaDhcp6`

### INV-006 - The daemon step is bounded
**Rule.** Putting a log level back asks the daemon for at most `RELOAD_TRIES` reloads and one restart per entry; "Jen keeps trying every minute" is for a person to read, never a restart a minute.
**Established.** Q158.
**Enforced at.** `investigation_logging._daemon_phase`.
**Tests.**
- `tests/test_investigation_logging.py::TestTheDaemonStepIsBounded`
- `tests/test_investigation_model.py::TestTheWalk` (invariant I3)

### INV-007 - A host restore is recorded as done only on the daemon's own answer
**Rule.** The Kea host writes `restored_at` only on one of four recorded evidences (three of a running daemon, and since helper build 25 `not-running`, below): the running daemon's own `config-get` (asked on its control socket) shows the logger the restored FILE has;
Kea's own completion id (`DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS`; `DHCP6_DYNAMIC_RECONFIGURATION_SUCCESS` for kea-dhcp6, helper build 24), read across rotation, when no socket answered; or a NEW active process running the validated file after the one restart. A
reload-START line is never completion, "the unit is active" is not evidence that Kea re-read its file, and the absence of a complaint is not evidence. A daemon that has answered once during a verification is judged only by its answer for the rest of that verification: no log line and no fresh process rescues it. A refused or unconfirmed restore is retried,
counted, and after ten ticks says a person has to act. The fourth evidence, `not-running` (build 25, Q284), is for a daemon there is nobody to ask: systemd says its unit is `inactive` or `failed`, the unit has no main pid and no process of the daemon's binary exists on the host, all asked at that moment. It is recorded only beside `how: "nothing"` (nothing was signaled and nothing started), and neither of the two beside anything else; a host that cannot list its processes, a unit in any other state and a process outside the unit are not this evidence.
**Established.** Q167 (the log), rewritten by Q168 after the beta.30 review found a started line accepted as completion. Q284 (K2: `not-running`).
**Enforced at.** `jen-kea-helper` `_reload_daemon` / `_restore_state` (the only writer of `restored_at`, beside `evidence`), for kea-dhcp4 and, since build 24 (Q283), kea-dhcp6: the daemon asked is the one the record is of (`_inv_socket`, `_inv_logger_now`), and the ids are that daemon's (`_inv_ids`).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestARestoreIsDoneWhenTheDaemonSaysSo` (run for both daemons)
- `tests/test_kea_helper_investigation.py::TestOneDaemonsEvidenceIsNeverTheNextDaemons`
- `tests/test_kea_helper_investigation.py::TestADaemonThatIsNotRunningIsLeftStopped` (the fourth evidence: only with `how: nothing`, never for a unit in another state, a stray process or an unlistable `/proc`)
- `tests/kea_compat/test_log_levels.py::test_the_daemons_own_control_socket_answers_config_get`
- `tests/kea_compat/test_log_levels.py::test_sighup_reload_log_lines`
- `tests/test_investigation_model.py::TestWhatTheWalkFound` (invariant I11)

### INV-008 - An unresolved host record is never overwritten by an arm
**Rule.** The Kea host's record of an unresolved investigation session is authoritative: an arm that does not match it (a Jen restored from an older backup, a second Jen, a stale sweep) is
refused with the record; the same session again is a no-op and the same restore with a later deadline is an extension. Jen shows the conflict and refuses to turn logging on over it.
**Established.** Q167.
**Enforced at.** `jen-kea-helper` `op_investigation_arm` (each daemon's record by itself since build 24: `_read_state(service)` before `_save_state(service, ...)`); `investigation_logging._host_phase` and `turn_on` for the display and the refusal.
**Tests.**
- `tests/test_kea_helper_investigation.py::TestAnUnresolvedHostRecordIsNeverOverwritten` (run for both daemons)
- `tests/test_kea_helper_investigation.py::TestTwoDaemonsOnOneHost`

### INV-009 - A host record that cannot be read is never reported as no session
**Rule.** A state file that exists and cannot be read is `bad-state`, not "nothing armed": arm, disarm, status and the timer's tick give one answer about it, none of them overwrites it, and Jen shows
it as an unreadable conflict (Health fails, turning logging on is refused) while the sweep still restores at the deadline.
**Established.** Q168.
**Enforced at.** `jen-kea-helper` `_read_state` (the one loader, three answers, asked for one daemon's record: `bad-state` is that daemon's alone since build 24); `kea_host._investigation_op` and `investigation_logging._host_phase` / `helper_gate` for the display and the refusal.
**Tests.**
- `tests/test_kea_helper_investigation.py::TestOneAnswerAboutTheStateFile` (run for both daemons)
- `tests/test_kea_helper_investigation.py::TestARecordBelongsToTheDaemonItsFileNameSays`

### INV-010 - Log evidence follows the file's identity and is never assumed
**Rule.** Kea's log is read incrementally and followed by the file's identity (device and inode) across rotation and truncation; an exhausted, rotated-away or unreadable log is unconfirmed, never success.
**Established.** Q168.
**Enforced at.** `jen-kea-helper` `_LogCursor`, `_await_reload`.
**Tests.**
- `tests/test_kea_helper_investigation.py::TestTheLogIsFollowedNotAssumed` (run for both daemons)

### INV-011 - Every host record is verified by the one contract
**Rule.** Whatever build armed a record, its restore is verified by the same contract (INV-007); a record is never presented as verified by a weaker rule, and one nothing can verify is refused at the arm
(`no-evidence`), not accepted.
**Established.** Q168.
**Enforced at.** `jen-kea-helper` `_restore_state` and `op_investigation_arm`.
**Tests.**
- `tests/test_kea_helper_investigation.py::TestABuild15RecordIsVerifiedLikeAnyOther` (run for both daemons)

### INV-012 - A restart is issued only after its budget is recorded on disk
**Rule.** The one restart a restore session may spend is written to the host's state file, and the directory synced, BEFORE `systemctl restart` is issued; a budget that cannot be recorded means
the restart is not issued and the session stays unresolved. A helper killed between the restart and the end of its work never restarts Kea a second time.
**Established.** Q168 (the save), Q170 (a failed save refuses the restart; the directory is synced).
**Enforced at.** `jen-kea-helper` `_reload_daemon` and `_save_state`.
**Tests.**
- `tests/test_kea_helper_investigation.py::TestARestartIsIssuedOnlyAfterItsBudgetIsOnDisk` (run for both daemons: the budget is each record's own)

### INV-013 - Failure to enumerate the host's records is never proof that none exist
**Rule.** A state directory that cannot be read is a failed tick (exit 1, reported), not "nothing armed"; `checked` counts only matched state files.
**Established.** Q170.
**Enforced at.** `jen-kea-helper` `_self_restore` (since build 24 the failed tick names both daemons: neither record could be looked for).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestAnUnreadableStateDirectoryIsAFailedTick` (run for both daemons)

### INV-014 - Malformed completion metadata is never a completed restore
**Rule.** A record that says it is done must be a completion the helper could have written (a deadline that parses, counters that are non-negative integers, a timestamp, a `how` of reload or
restart, an evidence of the three it writes); otherwise it is `bad-state` from all four ops. A completed record from before evidence existed is usable and is reported `legacy-unverified`,
never given an evidence it did not have.
**Established.** Q170.
**Enforced at.** `jen-kea-helper` `_state_usable` (through `_read_state`, the one loader; since build 24 a record whose `service` is not its file's is `bad-state` as well).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestTheCompletionValidator` (run for both daemons)

### INV-015 - The helper reads a credential or opens a socket only inside its walls, and only from a config it validated
**Rule.** A credential file named by a config is read only from under `/etc/kea` (bare name, regular file, bounded, owned by root or the daemon's account, not group- or world-writable, no symlink);
a unix control socket is used only under `/run/kea`, `/var/run/kea` or `/tmp`; and neither is derived from a config until `-t` has passed on it in this process.
**Established.** Q170 (after the release audit of Q168 proved the helper could be made to send a root-readable file to a local port).
**Enforced at.** `jen-kea-helper` `_read_credential`, `_socket_path_ok`, `_restore_locked` and `_arm_locked` (the same walls for kea-dhcp6's socket and credential since build 24: `_inv_socket` is `_control_socket` with the service, and the credential is read as the account of that service's unit).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestTheCredentialAndSocketWalls`
- `tests/kea_compat/test_log_levels.py::test_the_daemons_own_control_socket_answers_config_get`

### INV-016 - Turning investigation logging on never takes a change out of a daemon whose transport is the API
**Rule.** Investigation logging's own writes stay on the file path (INV-001: the host restores the FILE), and turning it on makes the daemon re-read that file. On a server whose
`config_transport` is `api` the turn-on's write is therefore asked what every other file write there is asked - does the file say what the daemon runs - and is refused before anything is
sent when it does not. That older question decides as it did in 7.4.3: the digest Jen last recorded for the daemon, then the file's times with what the daemon runs (`file_proof`, CFG-004), and its
functions answer as they did, held by recorded answers. (Q291, E26) It has a hole: a page view records whatever the daemon runs as the newest `kea` row, and a file that is Jen's own last rendering is
proved whatever the daemon runs, so a subnet another program had set ended with "investigation logging on" once a page had been opened. So after it, and only after it said yes, one thing more is
asked, one way: does the running daemon have something its file does not hold (`kea_only_running.places`)? That question never permits anything. Registered limit: the comparison is an additional question; where it does not see a difference the turn-on goes on as it did in 7.4.3. The
default is "differs", and only a row that was recorded on a real Kea lets a place through (`jen/data/kea_reading*`: what Kea writes out by itself, what it gives a scope from the one above, the three numbers of a lifetime, another
spelling of the same value, and the keys Kea shows only at the scope they are set at, so that a value the running scope takes from above is seen; each row has its recorded pairs, and a rule about scopes has pairs with the value given at each scope above). A version nobody recorded is read with the rows of the nearest lower minor,
and no version with none. Known to be blind: `csv-format` of an option that has no value (Kea then sends a client the same, or does not take the file and goes on with what it runs); and the ORDER of a list of objects, which can matter to a client (two classes swapped in the running Kea: a client in both gets the other one's lifetime; real Kea, and the same in 7.4.3). Each is pinned by a test of its own (`test_what_this_question_does_not_see`, `test_limit_the_order_of_a_list_of_objects_is_not_seen`), so a fix turns one red and this line goes with it. What only the FILE says is not this question's business, by design (`test_limit_what_the_file_has_and_kea_does_not_is_not_seen`): a class another program took out of the running Kea comes back with the reload, and an edit Kea has not loaded is the older question's (except at a rotation, which asks nobody that: its restart loads the edit). Where
a comparison is the only ground, the way out is one box a superadmin ticks: it names the places, never a value, stands for exactly that running configuration, that file and those places (`ends_token`),
and the audit row `INVESTIGATION_LOGGING_ENDS` names what was ended. The restore of a revision is named beside it only where the newest revision is what Kea runs and the restore is taken, and a restart is named only for an edit
Kea has not loaded. The other writes at this choke point that end in a restart on a Live API server (Kea's own control socket) are asked the same and have no box, so they are refused only where that restore is a way out, and go on as in 7.4.3 elsewhere; and so is the switch to File over SSH
(`kea_transport_switch._proof_for_the_file`), after which the file is what Kea is restarted on. The rotation of Jen's Kea CA restarts Kea with no write of its file, so it asks for itself (`_rotation_would_end`, Q291; of the older questions neither the digest Jen last recorded nor the file's times, which 7.4.3 never asked of a rotation: its restart loads an edit Kea has not read, and what that edit takes the place of is named): every Live API target, under the change lock, before a CA is staged, a certificate issued or one installed, and one refusal refuses the whole rotation (one box for all its servers, where a comparison is every refusal's only ground); `moved_since` is asked again before each target's install. Two exceptions, both registered: the roll back, and a certificate put back after a setup that failed, are repairs and are not asked (they say that Kea was restarted); and where the rotation replaces a DAMAGED CA a daemon that does not answer is named and goes on, because Jen may be unable to reach it for that very reason. The writes that take the marker OUT (turn off, the sweep's restore, a revert) are never asked: the host's deadline waits on nothing.
The refusal is `api_daemon_differs`'s own sentence, whichever it is: one that names a difference (a value below a hook's `parameters`, an `http-headers` or a `user-context`, or under a key that is a secret, is never in it), or `pending_block`'s for an earlier change that is unresolved or whose
record is damaged or unreadable (those carry the reconcile's own note, so they are not a fixed list). One more is the turn-on's alone (Q236, AU3): a daemon whose running
configuration cannot be READ is a refusal there (`must_answer`), with the reason the read gave (Q237, AV11), because the question unanswered is not the answer "no
difference". For every other write a daemon that cannot be read is still not a difference (Q212's stated limit).
(Q291, RE) A file that carries everything the daemon SHOWS can still lack a value the daemon holds: an option value Kea does not report (CFG-017). So where the file is proved, the turn-on
is asked one thing more (`kea_api_config.reload_refusal`): does the daemon show such an option with no value at a place where nobody knows what it holds? Where Kea's file has no value there, the
reload could end a value that is in no file; where it has one (E18), the running value may be another and the reload would put the file's in its place. The turn-on is refused with nothing
written, naming the option, the place and the ways on for each of the two. Where the witness knows, the daemon holds what the file says, the reload changes nothing and the turn-on goes.
Until 7.4.4 it was turned on, said so, and the value was gone. A turn-on whose reload Kea does not take puts the file back and records that the daemon still runs it (E20, CFG-004), so it does
not leave the server refusing changes. After the turn-on's own reload Jen records that the daemon has read the file and never whose its last configuration is (E15), so a server that shows an option with no value is
refused while logging is on, and every other server takes changes. The reload that ends the session is recorded by the commit the Kea host names (`note_the_reload`; its helper from build 28), so
the session does not leave the server refusing changes afterward; where the host cannot say whose the last commit is (a Kea that logs to stdout), only a server that shows an option with no
value is refused until Kea is restarted, and without any answer nothing is recorded and the next change may be refused (CFG-017). What stays open, registered: the Kea host's own
timer puts the logger back with a reload whether or not Jen runs, and a value the daemon was given after the session began (by another program) ends with it.
The questions above take a while, and the write and the arming of the Kea host come after them, so the last thing before the reload is one question more (`moved_since`): is what Kea reports, and the commit it is on, still
what the first comparison saw. If not, or without an answer, the turn-on stops, the file is put back and Kea is not made to read anything. Registered with it: a change that arrives between that answer and the reload, a few
milliseconds, still ends; a hook command that changes nothing Kea reports moves no commit and is not seen; and to settle its own record, a Kea host whose helper cannot ask Kea on a control socket (an https
one only) sends the signal that makes Kea read its file, which ends the other program's change after all.
**Established.** Q214 (the hand-off Q212 left open, decided: the writes do not move to the API; the reload's cost is closed at turn-on); Q236 (AU3, the unanswered question); Q291 (the pass on 7.4.3, RE; readers B1 and C1, E26).
**Enforced at.** `jen/services/kea_api_config.py` (`api_daemon_differs`, `only_running`), `jen/services/kea_only_running.py` (`places`), `jen/services/kea_host.py` (`investigation_writer(compare=True)`, read in `apply_config`), passed by `investigation_logging.turn_on` alone through `_change`.
**Six layers of the commit the Kea host names (`commit` in `/var/lib/jen-kea-helper/investigation-<service>.json`, Q291, helper build 28).** Live: the helper asks Kea for it right after its own reload, once the log
shows that reload alone (`TestTheReloadIsNamedByTheOneWhoMadeIt::test_the_commit_is_asked_right_after_the_proof_and_answered_everywhere`). Persisted: in the host's own record of the session, beside `restored_at` (the same
test). Derived: the two records Jen stores from it, the vouch and the record of the reload (`TestAReloadIsAskedFirst::test_investigation_logging_leaves_the_server_taking_changes`). Delivered: in the reply of
`investigation-disarm` and `investigation-status`, and only in the shape Jen reads
(`TestTheReloadIsNamedByTheOneWhoMadeIt::test_a_commit_of_another_shape_in_the_record_is_not_shown_and_the_record_stays_good`). Restored: no backup of Jen has it; one that the Kea host's own backup brings back names a commit
the daemon no longer has, and Jen records nothing from it: Kea's numbers of the commit differ, and so does the time of the statistic the record names, and each of the two is enough
(`TestASettingsTableFromABackup::test_the_kea_hosts_own_record_put_back_from_that_hosts_backup`). Exported: nowhere; the support bundle asks the helper for no session.
**Tests.**
- `tests/test_kea_tls_rotation.py::TestTheRestartOfARotationEndsNothingOnlyTheRunningKeaHas`
- `tests/test_investigation_model.py::TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon`
- `tests/test_q291_o_reads_its_file.py::TestATurnOnAsksWhatTheDaemonRuns`
- `tests/test_q291_o_reads_its_file.py::TestTheLastQuestionBeforeTheReload`
- `tests/test_q291_o_reads_its_file.py::TestTheSwitchToFileOverSSH`
- `tests/test_q291_o_reads_its_file.py::TestTheBox`
- `tests/test_q291_only_running.py::test_a_server_that_runs_its_file_is_named_nothing`
- `tests/test_q291_only_running.py::test_what_kea_shows_of_one_file_and_not_of_another_is_named`
- `tests/test_q291_only_running.py::test_every_row_has_its_witness_and_every_scope_rule_one_at_each_scope`
- `tests/test_q291_old_answers.py::test_the_walks_answer_as_they_did`
- `tests/test_q291_old_answers.py::test_the_proof_and_the_refusals_answer_as_they_did`
- `tests/test_investigation_logging_routes.py::TestTheBoxForWhatOnlyTheRunningKeaHas`
- `tests/test_kea_changeset_transports.py::TestSecondPassRowsOfTheChangeSet::test_turning_logging_on_is_asked_the_same_question_and_nothing_is_sent`
- `tests/test_kea_changeset_transports.py::TestSecondPassRowsOfTheChangeSet::test_a_write_that_takes_the_marker_out_inside_a_turn_on_is_not_asked`
- `tests/test_kea_changeset_transports.py::TestSecondPassRowsOfTheChangeSet::test_only_turn_on_asks_and_both_of_loggings_writes_stay_on_the_file`
- `tests/test_kea_changeset_transports.py::TestSecondPassRowsOfTheChangeSet::test_a_turn_on_is_refused_when_the_daemon_cannot_be_asked`
- `tests/test_kea_changeset_transports.py::TestSecondPassRowsOfTheChangeSet::test_every_write_that_is_not_a_turn_on_still_goes_ahead_over_a_silent_daemon`
- `tests/system/test_boundaries.py::test_26_turning_logging_on_never_takes_a_change_out_of_a_daemon_whose_transport_is_the_api`
- `tests/test_q291_o_witness.py::TestAReloadIsAskedFirst`
- `tests/test_q291_o_witness.py::TestAReloadIsAskedWhereTheFileHasAValueToo`
- `tests/test_q291_o_witness.py::TestATurnOnThatDidNotTakeLeavesNoLock`
- `tests/test_kea_helper_investigation.py::TestTheReloadIsNamedByTheOneWhoMadeIt`
- `tests/test_q291_u_stored_records.py::TestASettingsTableFromABackup::test_the_kea_hosts_own_record_put_back_from_that_hosts_backup`

### INV-017 - A change of Kea's log output is proven by the log itself or put back
**Rule.** Kea accepts a logger whose file it may not write ("Configuration successful.") and then logs nothing anywhere (measured on kea-dhcp4 3.0.5), so an accepted change proves
nothing. When Settings → Kea → Kea logging moves a server's `kea-dhcp4` logger to a file (alone, or beside the journal), the change stands only on a line that carries a one-time value
Jen sent to the running daemon AFTER the change (`jen-log-proof-` and 32 hexadecimal digits, one value per change): the daemon is asked to write it and the file is read through the
Kea host's helper (its last 1000 lines each time, the most the helper returns), up to five times one second apart, and the line must be WHOLLY a line of Kea's default pattern whose message is `COMMAND_RECEIVED Received command '<value>'` (at
INFO and DEBUG, where Jen sends a command of that name, which Kea does not know) or starts with `DHCP4_PARSER_FAIL ` and holds the value (at WARN and ERROR, where a command writes no
line and Jen sends a `config-test` with one setting of that name, which Kea refuses and does not apply: measured on kea-dhcp4 3.0.5 and 3.2.1, the daemon's configuration digest and
its whole `config-get` answer are the same before and after). Every line that can be written at the `kea-dhcp4` logger's severity is asked for (`kea_config_edit.logger_proof_asks`, read from the severity alone: both at INFO and DEBUG, the configuration test's at WARN and ERROR), the first try asking for the first alone and every later try for all, and either one arriving is the proof. Jen holds no name of a Kea logger and does not read what the configuration's logger entries besides `kea-dhcp4` do (Q253 matched two names; Kea honors more, and an entry may divert nothing). When no asked line arrives and the configuration has such entries, Jen cannot tell an entry that keeps every line out from a file Kea may not write, and the change is judged as at FATAL and NONE. A line that holds the value outside that shape, and a line of that shape without the value - a line Kea wrote before the
change, a line of a second kea-dhcp4, a line that imitates Kea with the right process id - prove nothing. At FATAL and NONE no command makes
Kea write a line, so there a change stands only on a file that was not there before the change and is there after it (Kea made it, so Kea may write it), or on a logger that already
named the file when the change takes no output away (Kea writes everywhere it wrote before; the operator is told it was not checked). Anything else - at any severity, and at FATAL and
NONE also a file Kea really writes when the change would leave it as the only output - puts the previous `output-options` back through the
same change path, and when that fails too the operator is told so and what the daemon runs now, or that the daemon did not answer. A change set that fails part way and cannot undo itself is told the same way. The sentences say what Jen did and read, never what Kea did.
Its assumption: the proof needs Kea's default line pattern, which the file output this card writes always has (it writes no `pattern`), and it does not defend against a process on the Kea host that can read the commands Jen sends to Kea.
That assumption reaches further than the control channel (measured on kea-dhcp4 3.0.5 and 3.2.1, Q253): when the change keeps the journal beside the file, the line Jen asks for is written to the journal too, so a program that reads the journal, rewrites that line into Kea's default pattern and appends it to a file Kea may not write proves the change - Kea then still logs to the journal; a logger entry that sends a line Jen asks for to the journal gives the same program the same proof for the file ALONE, and the `kea-dhcp4` logger then writes nowhere (measured on kea-dhcp4 3.0.5 and 3.2.1, BN1 of the pass on v7.2.2; Q255 does not close it, by the maintainer's decision of 2026-11-28); and a reader of a control channel that is not encrypted, which can also write the file, does the same for the file alone.
From the change's first read to its last write the server is held
(`hold_log_output`): a second change of the same server, and a turn-on of investigation logging for it, are refused while it is held and never wait, so nothing lands between a write
and its proof or put-back; turning logging off, the sweep and the Kea host's own restore are never held back. A change that was put back, one that could not be put back and one that failed part way and could not be undone are each in the audit log (`KEA_LOG_OUTPUT`). A file choice
for a server Jen cannot read a log from (no SSH host, no helper) is refused before anything is sent, and so is ANY choice while investigation logging is on or unresolved for that
server - a marker in the running config or in the file (readable or damaged), an entry in Jen's record, or a session the Kea host holds: the restore of a session that created the logger
entry removes the whole entry, and the new output with it. (A Kea host that cannot be asked is not a refusal of this check; measured on kea-dhcp4 3.0.5, with SSH away the change set itself
refuses a Live API server's change, because it cannot read the file it must prove the write against.) Only the `kea-dhcp4` logger's `output-options` are ever written; its severity, debuglevel and user-context are not touched. One exception is stated,
not hidden: a configuration with NO `kea-dhcp4` logger entry gets one, written as `severity: INFO, debuglevel: 0`, which is Kea's own default.
**Established.** Q249; the hold, the proof by Kea's own line and by the file Kea created, Q250; the audit row of a change that could not undo itself, Q251; the proof by a line that carries a value Jen sent after the change (in place of Q251's process id and of the lines a named file held), Q252; the line chosen from the configuration, the helper's whole read, the record of a read only where the read found the file, and the journal case stated, Q253; every line asked for and either one the proof, no logger name held, the case of no line with logger entries besides `kea-dhcp4`, and the journal case of such an entry stated, Q255; an answer that does not carry the value is not the daemon's (a Control Agent that cannot reach it), and the sentence says what the reads returned, Q256.
**Enforced at.** `jen/services/kea_log_trace.py` (`change_log_output`, the one function that applies and proves, with `_ask_for_a_line` and `_kea_wrote`; `hold_log_output`; `investigation_blocks_log_output`) and
`investigation_logging.turn_on` (wrapped by `_holds_the_logger`), over the pure edit
`kea_config_edit.set_logger_output` / `restore_logger_output` and the one predicate for a session on the host, `investigation_logging.host_session_refusal`.
**Tests.**
- `tests/test_q252_b.py::TestTheLineThatProves`
- `tests/test_q255.py::TestWhichLinesAreAskedFor`
- `tests/test_q255.py::TestJenHoldsNoLoggerNames`
- `tests/test_q255.py::TestAnEntryThatKeepsOneLineOut`
- `tests/test_q255.py::TestAnEntryThatDivertsNothing`
- `tests/test_q255.py::TestNoLineArrivedAndThereAreOtherEntries`
- `tests/test_q255.py::TestWhatTheRegistryAssumes`
- `tests/test_q256.py::TestAnAnswerThatIsNotTheDaemons`
- `tests/test_q256.py::TestWhatTheReadsReturned`
- `tests/test_q253.py::TestABusyServer`
- `tests/test_q253.py::TestWhatTheRegistryAssumes`
- `tests/test_q252_b.py::TestWhatIsAsked`
- `tests/test_q252_b.py::TestAskedAtInfoAndDebug`
- `tests/test_q252_b.py::TestAskedAtWarnAndError`
- `tests/test_q252_b.py::TestFatalAndNone`
- `tests/test_q252_b.py::TestStatusGetIsNeverAsked`
- `tests/test_q252_b.py::TestTheSentences`
- `tests/test_q252_b.py::TestOverTheDaemonsOwnApi`
- `tests/test_q249_a.py::TestTheProof`
- `tests/test_q250_a.py::TestTheAuditRow`
- `tests/test_q251_a.py::TestTheProofIsThisDaemonsLine`
- `tests/test_q251_a.py::TestTheNameAloneIsNotEvidence`
- `tests/test_q251_a.py::TestSeverityNone`
- `tests/test_q251_a.py::TestThePutBackSaysWhatJenSaw`
- `tests/test_q251_a.py::TestAChangeThatCouldNotUndoItself`
- `tests/test_q249_a.py::TestTheRouteRefuses`
- `tests/test_q249_a.py::TestThePureEdit`
- `tests/test_q250_a.py::TestOneChangeAtATime`
- `tests/test_q250_a.py::TestTheProofIsKeasOwnLine`
- `tests/test_q250_a.py::TestAboveInfo`
- `tests/test_investigation_model.py::TestTheWalk` (the operation `op_log_output`, I15 and I17)
- `tests/test_investigation_model.py::TestTheLogOutputChangeIsRefusedWhileASessionIsOpen`

### INV-018 - A daemon's host record is its own: one daemon's session is never judged, proved or ended by the next daemon's
**Rule.** A Kea host holds one record for each daemon the helper restores (`investigation-dhcp4.json`, `investigation-dhcp6.json`) under one timer. A record is restored at ITS deadline and at no other;
arming, extending, disarming or failing one never rewrites the next; a record that cannot be read, or whose `service` is not the one its file name says, is `bad-state` for that daemon while the next
is still restored; and every evidence for `restored_at` (INV-007) is that daemon's own - its section, its root logger, its control socket, its unit, its log ids - so a `config-get` answered by
kea-dhcp4, a `DHCP4_` completion line or a restart of kea-dhcp4 never records a restore of kea-dhcp6, nor the reverse. A daemon name is written in the helper's tables and nowhere else in its
investigation half, and for kea-dhcp4 the helper decides what build 23 decided.
**Established.** Q283 (helper build 24).
**Enforced at.** `jen-kea-helper` `_INV_SECTIONS` / `_INV_LOGGERS` / `_INV_IDS` (the three tables every function of the investigation half reads its daemon from), `_state_usable` (the record's `service`
is its file's), `_self_restore` (each record under its own lock and its own deadline).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestTwoDaemonsOnOneHost`
- `tests/test_kea_helper_investigation.py::TestOneDaemonsEvidenceIsNeverTheNextDaemons`
- `tests/test_kea_helper_investigation.py::TestARecordBelongsToTheDaemonItsFileNameSays`
- `tests/test_kea_helper_investigation.py::TestBuild24AddsNoOpNoUnitAndNoDaemonNameOutsideItsTables`
- `tests/test_kea_helper_investigation.py::TestTheSharedVectors`

### INV-027 - One record's trouble never holds the tick's next record past its deadline
**Rule.** The Kea host's tick works each armed record under a guard of its own: an exception, a failed restore or an unreadable record is that record's failure and the loop goes on. Records are worked most overdue first, and the steps that can take long are bounded and come last: a config lock somebody holds is not waited for and the one restart is not issued until the other records have been worked, the lock is then waited for at most 20 s, and the restore's `-t` (30 s) and `systemctl restart` (60 s) have timeouts, a timeout being a failed attempt the next tick retries. The timer unit says `AccuracySec=1s`. A daemon whose own restore is in order is back within INV-001's 120 s whatever state the host's other daemon, its file, its lock or its record is in.
**Established.** Q284 (K1, K3; the pass on Q283, row FO: a held lock, a frozen daemon, a hanging `-t` and an exception in kea-dhcp4's record each kept kea-dhcp6 at DEBUG 55 past its deadline + 120 s on the real timer, and the reverse).
**Enforced at.** `jen-kea-helper` (`_self_restore`, `_tick_guarded`, `_overdue_first`, `_Later` out of `_restore_state` and `_reload_daemon`, `_run_kea_test`'s `timeout`, `_TIMER_TEXT`).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestOneDaemonsTroubleNeverHoldsTheNextDaemonsRestore` (both ways round)
- `tests/test_kea_helper_investigation.py::TestTheRestoresSlowStepsAreBounded`
- `tests/test_kea_helper_investigation.py::TestTheTimerFiresWithinASecondOfItsMinute`

### INV-028 - Neither the Kea host nor Jen starts a daemon to restore its logger
**Rule.** At the deadline, and at a disarm, a daemon that is not running has its FILE restored and is left stopped: no signal, no restart, no start, and the restart budget unspent. The record is closed on the evidence `not-running` (INV-007) and says which word systemd had for the unit (`inactive`, `failed`), so Jen can say the daemon was not running and was left stopped. Whether a DHCP server runs is its operator's decision; a logging session never changes it. Since Q285 the helper issues no verb that starts a unit (the one restart is `systemctl try-restart`, and the question is asked again immediately before it), and a unit that cannot be found with no process of the daemon is `not-running`. Since Q286 neither does Jen's restore: it sends `try-restart`, and only for a unit the host said is running; an unanswered question, `deactivating`, `activating` or an unknown word restarts nothing, keeps the session and says what to do; a process beside a stopped unit (helper build 27 `outside_unit`) is not stopped and the session is not closed. Since Q288 a restart systemd accepted and the operator stopped before the hold check is a daemon left stopped, and no sentence asks a person to stop a process.
**Established.** Q284 (K2, the maintainer's decision M3; the pass on Q283, reader H, H4: build 24 started a kea-dhcp4 its operator had stopped during a session). Q285 (the pass on Q284, HP, HQ, HS: build 25 still started it with a hand-run process beside the unit and with a stop inside the wait for the SIGHUP, and Jen's own restart started it). Q286 (the pass on Q285, JN and KD: Jen's restore still canceled a stop in progress and, on a host with only the legacy grant, started every stopped daemon).
**Enforced at.** `jen-kea-helper` (`_not_running`, first thing in `_reload_daemon`, which every restore goes through, and again before its `try-restart`); `jen/services/investigation_logging.py` (`_restore_restart`, `_unit_question`); `jen/services/kea_host.py` (`service_action`, `_restart_on_an_older_helper`, `_legacy_try_restart`).
**Tests.**
- `tests/test_kea_helper_investigation.py::TestADaemonThatIsNotRunningIsLeftStopped::test_the_tick_restores_the_file_and_starts_nothing`
- `tests/test_kea_helper_investigation.py::TestADaemonThatIsNotRunningIsLeftStopped::test_a_disarm_restores_the_file_starts_nothing_and_says_so`
- `tests/test_investigation_model.py::TestADaemonItsOperatorStoppedIsLeftStopped::test_stopped__the_hosts_timer_closes_the_session__the_sweep_drops_the_entry_and_starts_nothing`
- `tests/test_kea_helper_investigation.py::TestBuild26NeverStartsAUnitThatDoesNotRun::test_no_line_of_the_helper_issues_systemctl_restart_or_start`
- `tests/test_kea_helper_investigation.py::TestBuild26NeverStartsAUnitThatDoesNotRun::test_a_daemon_stopped_while_the_routine_waited_for_its_sighup_is_left_stopped`
- `tests/test_kea_helper_investigation.py::TestBuild26NeverStartsAUnitThatDoesNotRun::test_a_unit_that_is_masked_or_removed_with_no_process_is_not_running`
- `tests/test_kea_helper_investigation.py::TestADaemonThatIsNotRunningIsLeftStopped::test_a_process_of_the_daemon_outside_its_unit_is_not_called_stopped`
- `tests/test_investigation_model.py::TestADaemonItsOperatorStoppedIsLeftStopped::test_jens_own_restart_step_leaves_a_stopped_daemon_stopped`
- `tests/test_investigation_model.py::TestADaemonItsOperatorStoppedIsLeftStopped::test_i23_is_red_when_jen_restarts_without_asking_the_units_state`
- `tests/test_investigation_model.py::TestADaemonItsOperatorStoppedIsLeftStopped::test_jn__a_host_that_does_not_say_the_unit_runs_gets_no_restart`
- `tests/test_investigation_model.py::TestADaemonItsOperatorStoppedIsLeftStopped::test_i23_is_red_when_an_unanswered_question_goes_ahead_with_restart`
- `tests/test_investigation_model.py::TestADaemonItsOperatorStoppedIsLeftStopped::test_kd__a_daemon_run_by_hand_beside_its_stopped_unit_is_not_closed_green`
- `tests/test_kea_host.py::TestTryRestart::test_jn__the_legacy_grant_sends_try_restart_and_never_restart`
- `tests/test_q288_h_rows.py::TestLW1_StoppedAfterJensOwnRestart::test_lw__the_session_ends_and_says_the_daemon_was_restarted_then_stopped`
- `tests/test_q288_h_rows.py::TestLV_AProcessUnderAnotherUnit::test_lv__the_sentence_is_true_of_a_second_daemon_and_never_asks_to_stop_it`

### INV-019 - A session of investigation logging is one daemon's: its key is made in one place, and nothing done for one daemon touches its twin
**Rule.** kea-dhcp4 and kea-dhcp6 of a server each have their own session: entry, deadline, marker, host record and restore. The key of an entry in Jen's record is made by
`_key(server_id, service)` and read by `_parse_key` and by nothing else in the tree (`<id>` for kea-dhcp4, as stored before kea-dhcp6 had sessions; `<id>:dhcp6` for kea-dhcp6, an in-memory handle: since Q284 kea-dhcp6's entries are STORED
in the setting `investigation_logging6` under the server id, INV-024); an entry under the key of the daemon it does not name is a damaged record. An operation on one daemon never changes its twin's file, running configuration or host record, and a
conflict shown for a daemon is one that daemon's own host record reported (INV-008 and INV-018, held on Jen's side).
**Established.** Q283 (D9, D10).
**Enforced at.** `jen/services/investigation_logging.py` (`_key`, `_parse_key`, `_for_daemon`: the one place a daemon's file, section, logger and unit are chosen).
**Tests.**
- `tests/test_investigation_logging_dhcp6.py::TestTheRecordKeyIsOne`
- `tests/test_investigation_logging_dhcp6.py::TestASessionIsOneDaemons`
- `tests/test_investigation_model.py::TestKeaDhcp6BesideKeaDhcp4::test_i21_is_red_when_turning_one_daemon_off_disarms_the_host_for_kea_dhcp4`
- `tests/test_investigation_model.py::TestKeaDhcp6BesideKeaDhcp4::test_i21_is_red_when_both_daemons_are_written_to_kea_dhcp4s_file`
- `tests/test_investigation_model.py::TestKeaDhcp6BesideKeaDhcp4::test_i22_is_red_when_kea_dhcp4s_host_record_is_read_for_kea_dhcp6`

### INV-020 - Investigation logging is on for one server at a time, whichever of its daemons are on
**Rule.** While an entry exists for either daemon of one server, turning logging on for either daemon of a second server is refused before anything is read or written there. Both
daemons of the one server may be on. The server is not removed from Jen while either is on.
**Established.** Q138 (one server at a time); Q283 (D10: the rule counts both daemons).
**Enforced at.** `jen/services/investigation_logging.py` (`_on_elsewhere`, read by `turn_on` under the record's lock; `blocking_removal`).
**Tests.**
- `tests/test_investigation_logging_dhcp6.py::TestASessionIsOneDaemons::test_one_server_at_a_time_whichever_daemon_is_on`
- `tests/test_investigation_logging_dhcp6.py::TestASessionIsOneDaemons::test_a_server_is_not_removed_while_either_daemon_is_on`
- `tests/test_investigation_model.py::TestKeaDhcp6BesideKeaDhcp4::test_i20_is_red_when_another_servers_session_does_not_refuse_a_turn_on`

### INV-021 - kea-dhcp6 is turned on only with IPv6 on in Jen; a kea-dhcp6 session that exists is shown and restored whatever that switch says
**Rule.** Jen's IPv6 switch gates turning investigation logging ON for kea-dhcp6 and drawing its buttons, as the opt-in switch gates turning on for both daemons. Neither is asked
by turn off, the sweep, forget, the banner, the Servers card, Health or the host's timer. With IPv6 off and no kea-dhcp6 session, nothing of kea-dhcp6 is read.
**Established.** Q283 (D11); Q167 (the opt-in switch gates ON only).
**Enforced at.** `jen/services/investigation_logging.py` (`_ipv6_on`, read by `turn_on` and by the page's offer; `_known`).
**Tests.**
- `tests/test_investigation_logging_dhcp6.py::TestKeaDhcp6NeedsJensIpv6Switch`
- `tests/test_investigation_logging_dhcp6.py::TestTheRecoveryLooksAtKeaDhcp6`
- `tests/test_investigation_model.py::TestKeaDhcp6BesideKeaDhcp4::test_i19_is_red_when_the_ipv6_switch_is_not_asked`
- `tests/test_investigation_logging_routes.py::TestWhatThePagesShowForKeaDhcp6`

### INV-022 - A restore of investigation logging never leaves a file Kea refuses
**Rule.** When putting the logger back leaves no logger entry, the `loggers` key itself is removed, for kea-dhcp4 as for kea-dhcp6: `kea-dhcp4 -t` and `kea-dhcp6 -t` (3.0.5, 3.2.1,
3.3.4) refuse an empty `loggers` list, so a restore that produces one is refused by the config test on the host and then by Jen's, and the logger is never put back: the session stays at
DEBUG 55 past its deadline (measured with the 7.4.0-beta.3 tree and helper build 23). The same transformation is the helper's
(`_restore_logger`), held identical by `tests/vectors/investigation_restore.json`.
**Established.** Q283 (Part 0a; measured on the three Kea versions: each daemon's own `-t` refused the file with the empty list and accepted the file with the key removed).
**Enforced at.** `jen/services/kea_config_edit.py` (`clear_investigation_logging`).
**Tests.**
- `tests/test_investigation_logging.py::TestSetAndClear::test_a_config_with_no_loggers_gets_an_entry_and_loses_it_again`
- `tests/test_q284_i.py::TestTheRegistryNamesTestsThatFail::test_a_restore_that_leaves_an_empty_list_is_seen`
- `tests/test_investigation_model.py::TestTheWalk::test_walk`

### INV-024 - kea-dhcp6's sessions are stored in a setting of their own; the record an older release reads is its own
**Rule.** The record of investigation logging is two settings: `investigation_logging` holds kea-dhcp4's sessions only, in the shape every release since Q165 has
written, and `investigation_logging6` holds kea-dhcp6's, keyed by the server's id. Nothing stored carries the in-memory handle `"<id>:dhcp6"`, and an entry of one
daemon in the other daemon's setting is a damaged record. So a box that goes back to the release it came from (a rolled-back update, a restored backup) reads a
record with no kea-dhcp6 entry and refuses nothing on its account. One half that cannot be read makes the whole record damaged: no entry of the readable half is
acted on until it is acknowledged or rebuilt. Both settings are rows of `settings`, which the export, the backup and the restore carry whole.
**Established.** Q284 (FB, decision M2: the pass on Q283, commit `9909a599`, which carries no tag, ran the readers of 7.3.2 and 7.4.0-beta.3 on a record holding `"1:dhcp6"`).
**Enforced at.** `jen/services/investigation_logging.py` (`_record`, `_read_store`, `_split`, `_save`).
**Tests.**
- `tests/test_q284_i.py::TestTheOlderReleasesReadTheRecordAsTheirOwn`
- `tests/test_investigation_logging_dhcp6.py::TestTheRecordKeyIsOne`
- `tests/test_investigation_model.py::TestTheWalk::test_walk`

### INV-025 - A logger entry Jen creates for investigation logging carries an output
**Rule.** When the daemon's file has no logger entry of the daemon's own name, the entry Jen adds carries `output-options`: a copy of the output of the daemon's
own logger of another name (`kea-dhcp4.packets`) when the file has one, under the spelling that logger uses, else `[{"output": "stderr"}]`, where kea-dhcp4 and
kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 were measured to write with no logger entry at all. Kea gives a named logger with no output no destination: without this the
session logs nothing, the INFO lines the daemon wrote before it included. The restore removes the created entry whole, so the file is byte for byte the file it was
(`tests/vectors/investigation_restore.json`, which the helper's `_restore_logger` passes too). An entry the file already has is the operator's and is not given one.
**Established.** Q284 (FN; measured, `tests/vectors/investigation_output.json`).
**Enforced at.** `jen/services/kea_config_edit.py` (`set_investigation_logging`, `_created_output`).
**Tests.**
- `tests/test_q284_i.py::TestALoggerJenCreatesHasAnOutput`
- `tests/test_investigation_logging.py::TestSetAndClear::test_a_config_with_no_loggers_gets_an_entry_and_loses_it_again`

### INV-026 - A kea-dhcp6 file write whose investigation question cannot be asked is refused
**Rule.** `guard_kea_write` asks `investigation_logging.file_write_refusal_for` before a write of kea-dhcp6's file or running configuration. When that function is
not there to ask, the write is refused with a sentence; it is never let through as if the answer had been "no session".
**Established.** Q284 (A7).
**Enforced at.** `jen/services/kea_host.py` (`guard_kea_write`).
**Tests.**
- `tests/test_q283_k.py::TestTheGuardAsksAboutKeaDhcp6::test_a_kea_dhcp6_write_whose_question_cannot_be_asked_is_refused`

### INV-030 - A session whose configuration file carries no marker is over; no Kea host is armed over it
**Rule.** The record on Jen's side never outranks the file. When the file is read and carries no investigation marker (none, and no damaged one), the entry is finished by the restore path, with a look at the
daemon; outside a turn-on the Kea host is never armed over such a file. A file that cannot be read decides nothing.
**Established.** Q288 (the pass on 7.4.0-beta.5, reader H, H1; the branch is in 7.3.2 too).
**Enforced at.** `jen/services/investigation_logging.py` (`_closed_outside`, used by `_host_phase` and the sweep's full scan; `_file_carries_marker`).
**Tests.**
- `tests/test_investigation_model.py::TestWhatTheWalkFound::test_q288_lf__a_session_ended_outside_jen_is_never_armed_again__i24`
- `tests/test_q288_h_rows.py::TestLF_AFileWithNoMarkerEndsTheSession::test_lf__put_back_by_hand_and_the_record_left__the_full_scan_ends_it_and_disarms`
- `tests/test_q288_h_rows.py::TestLF_AFileWithNoMarkerEndsTheSession::test_lf__a_damaged_marker_is_not_read_as_no_marker`

## Access control and shared definitions

### RBAC-001 - Stored data is judged by its own subnet; a hidden object never influences a visible answer
**Rule.** Subnet-scoped data is judged by the stored object's own subnet, a live act by the current subnet, and an object in a subnet the caller cannot see never influences an answer the
caller can.
**Established.** Q143, Q144, Q145, Q146, Q147. Q224 (AJ4: `/settings/logs` - audit and alert-delivery rows carry no subnet - is for unrestricted callers only, refused at the route as Doctor is; AJ5: a subnet id that is not a whole number refuses the Users form whole in `set_user_subnets` and `edit_user`, as in `add_user` since Q171). Q225 (AK1: a subnet-restricted admin's alert channel never stores NULL - every subnet). Q226 (AL1, AL2, AL24: a restricted admin reads, edits, tests and deletes only an alert channel whose scope lies inside their own, and the channel list is the same set; a channel for every subnet prints that it is). Q226 (the review's P1 #2, Fable: P2 - no form writes it: `channel_allows_subnet` delivers NO subnet-specific alert for a scope that is present but empty, not a list of ids or unreadable; NULL stays the one deliberate "every subnet"). Q227 (the pass on 7.0.0-beta.12. AM2: a channel limited to some subnets was sent the daily summary, whose text names every subnet - a whole-network alert type goes only to a channel for every subnet, on the form and at delivery. AM22: the settings landing page counted every enabled channel for an admin limited to some - it counts what the Alerts page lists. AM24, AM25: the stored scope had three readings that disagreed about a damaged one - `alerts.channel_scope` is the one reading, a damaged scope is the empty tuple for delivery, for the route and for the page, and the card says it cannot be read).
**Enforced at.** `add_subnet_restriction` / `assert_subnet_access` (`jen/services/access.py`) and the authorization matrix; `_may_act_on` in `jen/routes/settings/alerts.py` at the page and the three acting routes (Q226); `alerts.channel_allows_subnet` at every delivery; `alerts.channel_scope`, the ONE reading of a stored scope (Q227: `channel_allows_subnet`, `channel_handles_alert`, `_may_act_on` and the page's card ask it, and a whole-tree source test holds that nothing else reads the value); `alerts.channel_handles_alert` with `WHOLE_NETWORK_ALERT_TYPES` at the form and at every delivery; `_enabled_channels` in `jen/routes/settings/__init__.py` (the landing page's count); `alerts.channel_inside` and `alerts.enabled_channels_for` (Q228, AN3: the ONE answer the list, the three acting routes and both pages that print a count ask - `/settings` and `/getting-started`, which Q227 left on a bare `COUNT(*)`; no statement under `jen/` outside a migration counts `alert_channels` in SQL)
**Tests.**
- `tests/test_authz_matrix.py::TestEveryDiagnosticRouteIsAccountedFor`
- `tests/test_authz_matrix_plugins.py::TestAStoredObjectIsJudgedByItsOwnSubnet`
- `tests/test_a_scoped_admin_reads_no_log.py::TestAScopedAdminReadsNoLog`
- `tests/test_a_scoped_admin_reads_no_log.py::TestASubnetIdThatIsNotAWholeNumberRefusesTheForm`
- `tests/test_authz_matrix.py` (the rows `settings logs`)
- `tests/test_a_restricted_admins_channel_covers_its_subnets.py::TestARestrictedAdminsChannelCoversItsSubnets`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestARestrictedAdminSeesOnlyChannelsInsideTheirScope`
- `tests/test_the_alerts_page_keeps_its_secrets.py::TestARestrictedAdminSeesOnlyTheirChannels`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestADamagedScopeDeliversNoSubnetSpecificAlert`
- `tests/test_client_problems.py::TestAnAlertAboutAClientWithNoSubnetFailsClosedForAScopedChannel`
- `tests/test_a_page_carries_only_what_it_names.py::TestOneReadingOfAChannelsScope`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheDailySummaryGoesOnlyToAChannelForEverySubnet`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheLandingPageCountsWhatTheAlertsPageLists`
- `tests/test_the_alerts_page_keeps_its_secrets.py::TestAScopedChannelIsNotSentTheDailySummary`
- `tests/test_a_secret_stays_with_its_destination.py::TestEveryChannelCountAsksTheService`

### RBAC-002 - A denial and a not-found are one message
**Rule.** A request for an object the caller may not see answers exactly as one for an object that does not exist; there is no oracle for what a hidden subnet holds.
**Established.** Q145, Q156, Q171 (the v4 per-object admin routes: lease release, reservation edit and delete, device edit and delete, subnet delete, edit, preview and move; the fixup: the API's reservation delete and device patch, Timeline, the subnet note and the reservation-add refusals).
**Enforced at.** The routes' shared refusal wording and `access.py`.
**Tests.**
- `tests/test_explain_route.py::TestAReservationInAHiddenSubnetIsNotAnOracle`
- `tests/test_q171_access.py::TestHiddenAndNonexistentAreOneAnswer`
- `tests/test_api_writes.py::TestAHiddenObjectIsAnsweredAsOneThatIsNotThere`
- `tests/test_q279_api6.py::TestCreate`
- `tests/test_q279_api6.py::TestDelete`
- `tests/test_q279_api6.py::TestLeases6OfOneDuid`

### RBAC-003 - The settings that decide who the superadmins are, and the restart that applies them, are superadmin and step-up
**Rule.** Where Jen's own database and Kea's database point, and the restart of Jen, are changed only by a superadmin whose password was confirmed in the last ten minutes: an admin who could
repoint `[jen_db]` at a database of their own and restart Jen would be whatever role that database says; and who may sign in, and with what role, is the same question (Q203: the `[oidc]` settings - `role_map`, `default_role` which accepts `superadmin`, `auto_create` - are a superadmin's with a recent password, as are the routes that write the Kea host's config file or restart its daemon by a call written in the route, authoring a Kea config, installing the helper, and replacing Jen's only SSH key: one `ast` walk over `jen/routes/` follows every chain of functions in `jen/` to the five writes (Q204 AT8 a) and a named list asks the rest. Q204: `install_kea_binary` (`apt` on every SSH host; a fetch route, so a stale confirmation is a 401 JSON with `reauth` that `jenFetch` follows - `recent_auth_required(fetch=True)`) and `toggle_ipv6` carry the step-up too, and `KNOWN_OPEN` is empty. The open population is exactly two ADMIN routes, named with their reasons: `restart_kea_server` (the Servers page's operational restart of kea-dhcp4 on its own saved host: it writes no config and chooses no destination - the maintainer's standing decision) and `investigation_logging` (an admin's by Q138/Q167)). Subnet creation, and the DDNS log and hostname lookup, are for a caller who may see
every subnet (the DDNS Verify tab too: it resolves any name and address through the Jen host). An admin makes the MFA policy stricter and never less strict - and the idle session timeout
and login rate limiting the same (Q224, AJ14): off or 0 is the least strict, fewer minutes, fewer attempts and a longer lockout are stricter, and the rate-limit MODE is part of the
strictness (Q225, AK2: `both` counts two buckets and locks on the larger, so an admin may move to it and may not leave it or trade one bucket for the other). The three measures are judged
together, so an admin cannot trade attempts for lockout length in either direction (AK24: the conservative side; a superadmin makes the trade).
**Established.** Q171. Q224 (AJ14: the two knobs beside the MFA mode had no ratchet). Q225 (AK2: the mode). Q226 (AL12: a permanent lockout is `PERMANENT_LOCKOUT`, never 999 minutes; AL18: the detection window for a lockout of 0 is the longest lockout the page accepts, so 0 is the strictest in both halves). Q226 (the beta.11 review's P2 #3 and #4: a PERMANENT lockout is a row in `login_lockouts` - migration 39 - read before the count, written when a bucket crosses the line under a lockout of 0 and ended only by clear-lockouts, since the attempts it was counted from are pruned; the countdown of a timed lockout is the Nth most recent attempt's expiry, N the threshold, the later bucket under `both`; the prune keeps a week, the longest lockout the page accepts). Clear-lockouts stays an ADMIN's act by decision (AL22): it resets counters and ends lockouts, changes no policy, and is audited. Q227 (AM3: an admin could set the lockout to 0 and make every lockout permanent - moving to 0 is a superadmin's change and the page says so; clear-lockouts stays an admin's and says how many attempts it cleared and how many permanent lockouts it ended. AM4: the OIDC callback recorded its failures under the one name `oidc`, so a handful of failed callbacks locked single sign-on for every account under a username mode - the callback names no account, `auth.NO_ACCOUNT`, and is counted by address alone).
**Enforced at.** `@_superadmin_required` + `@_recent_auth_required` on `save_infra_jen_db`, `save_infra_kea_db`, `save_infra_kea6`, `save_oidc`, `generate_ssh_key`, `config_history_restore`, `import_windows_apply`, `author_kea_config_post`, `install_kea_helper` (Q203 AS2), `install_kea_binary` and `toggle_ipv6` (Q204 AT6) and EVERY route that restarts Jen (Q202 AR6: `restart_jen`, `save_ports`, `upload_cert`, `remove_cert` - the verifier is the `ast` test over every caller of `runtime.restart_service()`); `current_user.all_subnets` in `add_subnet`, `add_subnet_post`,
the DDNS status context and `ddns()` (the Verify tab); the rank table in `save_mfa_mode`; `_session_looser` and `_rate_limit_looser` in `jen/routes/settings/security.py`; `auth.is_locked_out` (the one reader and writer of `login_lockouts`), `clear_lockouts` (its one deleter); `save_rate_limit`'s refusal of a lockout of 0 from an account that is not a superadmin (Q227); `auth.NO_ACCOUNT` at the OIDC callback's six rate-limit calls (Q227). `auth.is_mfa_locked_out` (Q228, the beta.13 review's #4: the second factor's countdown is the Nth most recent attempt's too - Q226 corrected the password limiter and left this twin on the oldest attempt; no statement under `jen/` reads `MIN(attempted_at)`).
**Tests.**
- `tests/test_q171_access.py::TestDatabaseCardsAndRestartAreSuperadminWithStepUp`
- `tests/test_kea_tls_rotation.py::TestEveryRestartOfJenIsBehindTheOneGate`
- `tests/test_route_gates.py::TestEveryWriterOfIdentityOrKeaConfigCarriesItsGate`
- `tests/test_route_gates.py::TestTheWalkIsTransitive`
- `tests/test_kea_authoring.py::TestTheKeaPackageInstallAsksForARecentPassword`
- `tests/test_kea6_service_toggle.py::TestTheIpv6ToggleAsksForARecentPassword`
- `tests/test_config_revisions.py::TestTheRestoreRouteIsHeldToItsSiblingsGate`
- `tests/test_q174_routes.py::TestOnlyASuperadminReplacesJensSshKey`
- `tests/test_oidc.py::TestOidcSettingsRoute`
- `tests/test_q171_access.py::TestAddSubnetNeedsEverySubnet`
- `tests/test_q171_access.py::TestDdnsStatusIsScoped`
- `tests/test_settings.py::TestMfaPolicyIsNeverWeakenedByAnAdmin`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestTheSecurityRatchetAndTheBounds`
- `tests/test_a_scoped_admin_reads_no_log.py::TestAnAdminMakesThePolicyStricterOnly`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestTheModeIsPartOfTheStrictness`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestTheLockoutSentinelAndTheWindow`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestAPermanentLockoutIsARow`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestTheRemainingTimeIsTheNthMostRecentAttempt`
- `tests/test_auth.py::TestAPermanentLockoutIsARowInTheDatabase`
- `tests/test_a_page_carries_only_what_it_names.py::TestOnlyASuperadminMakesALockoutPermanent`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheCallbackNamesNoAccount`
- `tests/test_a_secret_stays_with_its_destination.py::TestTheMfaCountdownIsTheNthNewest`

### RBAC-004 - Where Jen reaches a Kea server, and so where its credentials go, is a superadmin's setting with a recent password
**Rule.** A config write that changes where Jen reaches a Kea server or sends a credential - the API URL, the SSH host, user or config path, the connection mode, a server added or removed, AND
every other endpoint a credential goes to (`[kea6]`, `[d2]`, both database hosts and ports, an additional server's IPv6 and D2 addresses) - is a superadmin's, with a password confirmed in the last ten
minutes, whichever route (or plugin or hand-made request) asked. The rule is asked where every write passes, not on a list of routes: a destination guard, beside (and asked before) the investigation
guard. Outside a request (`install.sh --configure`, tools) and for a request that is not a signed-in session (an API key) there is no caller to judge. An admin sees the cards as facts and the probe is
limited to the host Jen already reaches, over no weaker scheme (`auth.no_weaker_scheme`, Q203: a probe is a credential send, and an admin's `http://` candidate against an `https://` endpoint would carry the saved credential in clear text). A password-only change is not a destination change here; CRED-002 and CRED-004 judge it.
**Established.** Q179 (the beta.9 review: an admin could point the Kea API, SSH, D2 or an additional server at a host of their own and receive the stored credential); Q180 (the beta.10 review: the guard saw
only the four identity keys, so a write of `[kea6] api_url`, `[d2] api_url`, a database host or an extra server's IPv6 or D2 address was not its question - it is asked of `destination_view` now).
**Enforced at.** `access.identity_change_needs_superadmin`, registered with `config.register_destination_guard` at import and imported by `create_app`; asked by `AppConfig._check_identity` (and so by
`preflight_identity_change`) from `AppConfig._write_parser` on `config.destination_view` - `identity_view`'s four keys and the mode PLUS the url of every endpoint `credentials.resolve` names PLUS the four TLS settings that decide who may RECEIVE what Jen sends (`api_ca`, `api_tls_verify`, `api_client_cert`, `api_client_key` - Q203 AS6). The investigation
guard keeps `identity_view` (its concern is WHICH Kea). A route that must ask for the confirmation inside its body (the setup wizard's POST steps, the IPv6 step) calls `access.step_up_redirect`, and a
confirmation made at the start of a request is remembered for its last write (`g.reauth_ok_minutes`), so the direct-socket routes are not asked a second time after they have changed the Kea host.
**Tests.**
- `tests/test_identity_guard.py::TestIdentityIsASuperadminsSetting`
- `tests/test_identity_guard.py::TestAConfirmationMadeAtTheStartOfARequestIsNotAskedAgain`
- `tests/test_setup_wizard_stepup.py::TestTheWizardAsksForTheConfirmationItNeeds`
- `tests/test_kea_connection_forms.py::TestEveryIdentityRouteIsASuperadminsForm`
- `tests/test_kea_connection_forms.py::TestAnAdminsProbeNeverDowngradesTheScheme`
- `tests/test_same_endpoint.py::TestNoWeakerScheme`
- `tests/test_credential_destinations.py::TestTheDestinationGuardSeesEveryEndpoint`

### RBAC-005 - The subnets themselves are scoped
**Rule.** A subnet's id, name, CIDR and counts are shown to an account only for the subnets it may see. RBAC-001 judges the data in a subnet; this judges the subnet: a list of subnets, a row per subnet, a message that
names one (a drift issue, a doctor finding, an undeclared id) or a scrape that prints every one is a reader of the subnet map, and every reader asks the question (`current_user.filter_subnet_map` / `can_access_subnet`), or is a
surface that needs every subnet (`all_subnets`: the Doctor, config history, the drift check, the metrics card and its save) or a superadmin's, or is a background job with no principal. A hidden subnet's row is DROPPED, never
renamed, and never counted into a visible row (Compare Leases). `/metrics` itself is a scrape endpoint authorized by a token and is unchanged: who may HOLD the token or set the open flag is the scope.
**Established.** Q156 (the About page), Q204 (Compare Leases, three Health checks, the drift route, the metrics settings - Opus's M1-M4 - and the readers the whole-tree sweep found: the OIDC mapping preview on Settings -> Security, the
D2 tab's reverse-zone hints).
**Enforced at.** `User.filter_subnet_map` / `can_access_subnet` (`jen/models/user.py`) at each reader: `kea_ha.compare_assigned(servers, subnet_filter=...)`, the `skip` for `not ctx["unrestricted"]` in `health._kea_config_drift`,
`_kea_subnets_declared` and `_config_doctor`, `current_user.all_subnets` in `check_config_drift_route` and `save_metrics_settings`, the metrics card's `can_grant_all_subnets`, the readiness row `kea32_removed_keys`, and every caller of `run_checks` / `readiness_checks` passing the caller's `unrestricted` (a source test); the whole tree by sweep S16.
**Tests.**
- `tests/test_invariant_sweeps.py::TestS16TheSubnetsThemselvesAreScoped`
- `tests/test_authz_matrix.py::TestTheBranchesRun`
- `tests/test_ha_console.py::TestCompareLeasesIsScoped`
- `tests/test_health_center.py::TestTheThreeChecksThatNameSubnetsAreForUnrestrictedAccounts`

### AUTH-001 - A password change ends every other session of the account
**Rule.** A session carries a fingerprint of the password hash it was opened under; `load_user` ends the session on its next request when the row's fingerprint is no longer the same, and the session
that made the change is rebuilt and stays. `token_version` moves in the same statement (it refreshes a cached role or subnet list; it never ends a session by itself).
**Established.** Q171.
**Enforced at.** `jen/__init__.py` `load_user`, `jen/models/user.py` `password_fingerprint`, `jen/services/oidc.py` `establish_session`.
**Tests.**
- `tests/test_q171_access.py::TestAPasswordChangeEndsTheOtherSessions`

### DEF-001 - One definition of a current lease, used everywhere
**Rule.** What counts as a current lease is spelled one way (`jen/services/leases_sql.py`) and every query that means it uses that spelling.
**Established.** Q145, Q153.
**Enforced at.** `jen/services/leases_sql.py`, held by a whole-tree source test.
**Tests.**
- `tests/test_active_lease.py::TestTheWholeTreeHasOneSpelling`

### DEF-002 - Pool use is the leases inside the pools, everywhere it is derived
**Rule.** A pool's use is the number of leases inside the pools, on every surface that shows or alerts on it; an unmeasured pool use is never replaced by another number.
**Established.** Q154, Q155, Q172 (Health's "near exhaustion" is the alert's own `pool_exhaustion_free` free addresses, no longer a flat 95 %).
**Enforced at.** The pool-use derivation and its whole-tree source test.
**Tests.**
- `tests/test_pool_used.py::TestNoPathReadsActiveLeasesAsPoolUse`
- `tests/test_pool_used.py::TestAnUnmeasuredPoolUseIsNeverReplacedByAnotherNumber`
- `tests/test_health_center.py::TestPoolUtilization`

### DEF-003 - One whole-number test for every form value and path segment
**Rule.** A value that must be a whole number is judged by `jen.services.text.is_whole` (ASCII digits, one to eighteen); `str.isdigit()`,
`isnumeric()` and `isdecimal()` are never the test under `jen/` (they accept a full-width or an Arabic-Indic digit that `int()` then raises on, or that a filter-and-convert comprehension
drops on the floor). A refusal is of the form whole, never of one value out of a list. (Q228, AN9: the rule used to add "and converted with `int()` only after it". No test scans for a bare `int()` on a request value - twenty sites have one inside a `try` - so the registry claims what its tests prove: the three predicates are never the test.)
**Established.** Q224 (AJ16: forty sites in nineteen files; AJ17: the OIDC subnet map raised on every login over one such digit). Q226 (AL13, AL19: the unrestricted branch of the channel's and the API key's scope writers refuse the form whole too; AL14: a query-string page number goes through `whole`, never a bare `int()`).
**Enforced at.** `jen/services/text.py` (`is_whole`, `whole`), held by a whole-`jen/` source test.
**Tests.**
- `tests/test_a_rollback_is_refused_before_its_set.py::TestOneWholeNumberTest`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestTheTreesSmallerRows`

## Delivery, configuration, files, migrations, transactions, liveness

### ALERT-001 - Attempted, delivered and recorded are different states
**Rule.** An alert's date or state is persisted only on delivery: a channel that failed leaves the alert due again, and a recovery follows a delivered warning.
**Established.** Q154, Q155, Q156, Q157, Q172 (every kind: `stale_reservation`, `config_drift_*` and `kea_down` / `kea_up` now go through `notify_condition` and its persisted state; the Problems sweep marks an alert attempted in the same transaction as its events and watermark, before the send). Q282: kea-dhcp6's own HA failover is the same contract under the key `<server id>:dhcp6` in both stores, and each daemon's state is its own.
**Enforced at.** `jen/services/alerts.py` (`notify_condition`, the daily summary, `check_kea_status_alert`, `check_stale_reservation_alerts`, `check_drift_alerts`), `jen/services/client_problems.py::sweep`.
**Tests.**
- `tests/test_alert_delivery.py::TestEveryChannelFails`
- `tests/test_ha_failover_is_delivered.py::TestAFailoverIsAnnouncedOnceAndOnlyWhenSomebodyTookIt`
- `tests/test_ha_failover_is_delivered.py::TestARecordThatCannotBeReadIsNotAFirstState`
- `tests/test_ha_failover_is_delivered.py::TestNoCallPassesWhatItsOwnFunctionDoesNotTake`
- `tests/test_ha_failover_is_delivered.py::TestAFailedHaCheckEndsTheHaCheckAndNothingElse`
- `tests/test_q282_ha6_pure.py::TestKea6FailoverIsAnnouncedOnceAndOnlyWhenSomebodyTookIt`
- `tests/test_q282_ha6_pure.py::TestKea6ARestartForgetsNothing`
- `tests/test_q282_ha6_pure.py::TestKea6ARecordThatCannotBeReadIsNotAFirstState`
- `tests/test_q282_ha6_pure.py::TestEachDaemonHasItsOwnState`
- `tests/test_q282_ha6.py::TestTheStoredRecord`
- `tests/test_alert_delivery.py::TestEventStyleAlertsRemember`
- `tests/test_client_problems_db.py::TestASweepIsOneTransaction`
- `tests/test_alert_delivery.py::TestTheDailySummaryIsDueAtOrAfterItsTime`
- `tests/test_alert_delivery.py::TestTheRecoveryFollowsADeliveredWarning`

### TIME-001 - Jen's clock is UTC, in SQL and in Python
**Rule.** Every connection Jen opens - the pooled ones, the direct fallbacks, the export and migration helpers - runs `SET time_zone = '+00:00'`, so `NOW()`, `CURRENT_TIMESTAMP` and Kea's own `lease4.expire`
are read on the clock Python uses; "today" is the UTC date; the Problems sweep's `now` is whole seconds (its columns are DATETIME(0)). A database host's zone changes nothing Jen shows or decides, and no code reads the box's local clock.
**Established.** Q172. Q224 (AJ10: Health reads the newest lease snapshot's age in the query that reads the stamp, and Explain places a revision in Jen's clock by the age the database measured). Q288 (the REST API judged a lease by the box's local clock).
**Enforced at.** `jen/models/db.py` (`SESSION_INIT`, which contains `SESSION_TIME_ZONE_INIT`, on all six connection sites) and `jen/services/dbexport.py`; `client_problems._now()` / `sweep`; `capacity.forecast`; `jen/routes/api.py` (`_utc_now`).
**Tests.**
- `tests/test_db_session.py::TestEveryConnectionIsUtc`
- `tests/test_db_session.py::TestNoConnectionIsOpenedWithoutIt`
- `tests/test_client_problems_db.py::TestTheSweepsClockIsWholeSeconds`
- `tests/test_kea_log_transactions.py::TestAClassListFromBeforeTheConfigChanged`
- `tests/test_q288_u_clock.py::TestNoLocalClockInTheProgram`
- `tests/test_q288_u_clock.py::TestTheApiJudgesALeaseInUtc`

### PLUG-001 - A plugin is registered whole or not at all
**Rule.** A plugin's blueprints are registered only after its `register(app)` returned: a `register` that raises leaves no route, no job and a per-process failure marker (`plugin_load_failed`, the exception CLASS only)
that the Plugins page shows. A required OS package counts as present when any binary it provides is on PATH (`OS_PACKAGE_BINARIES`), and every package a bundled manifest declares is in that map and in the root
updater's allowlist.
**Established.** Q172.
**Enforced at.** `jen/services/plugins.py` (`_run_register_blueprints_last`, `_load_plugin`, `missing_os_packages`).
**Tests.**
- `tests/test_plugin_registry.py::TestBlueprintsAreRegisteredLast`
- `tests/test_plugin_registry.py::TestOsPackageBinaryMap`

### PLUG-002 - Of two copies of a plugin, one this Jen can run is never hidden by one it cannot, and between two it can run the higher version wins
**Rule.** Where the trees hold two copies of one plugin id, a copy this Jen can run (`requires_jen`, `plugin_api`) beats one it cannot; between two alike in that the higher manifest version runs, on a tie the later tree (the copy installed from the page). The Plugins page says which copy does not run and why.
**Established.** Q286 (JX of the pass on Q285: a copy installed earlier read IPv6 rows as IPv4 rows). Q288 (MM 4).
**Enforced at.** `jen/services/plugins.py` (`_supersedes`, `discover_plugins`, `_plugin_dir`).
**Tests.**
- `tests/test_q286_loader.py::TestTheHigherVersionWins`
- `tests/test_q286_loader.py::TestWhatEveryNeighborDoes`
- `tests/test_q286_loader.py::TestAgainstTheDatabase`
- `tests/test_q288_r_mm.py::TestACopyThisJenCannotRunHidesNothing`

### CFG-001 - Every config write holds one lock across read-modify-replace, and the installer honors the same flock
**Rule.** Jen's config file is written under one lock for the whole read-modify-replace (a thread lock and an advisory `flock` on the lock file), and `install.sh --configure` takes the same one.
**Established.** Q152, Q153, Q155. Q282 (the key `config_transport6`, kea-dhcp6's own write mode, is written and removed through `app_config` - `write_value` and `mutate` - under this one lock, by the switch of a superadmin; nothing else writes it).
**Enforced at.** `AppConfig._write_lock` / `_file_lock`; `tools/private_write.py --lock` for the installer.
**Tests.**
- `tests/test_config_file_lock.py::TestAnExternalProcessAndTheServiceDoNotLoseEachOthersWrites`
- `tests/test_installer_trust.py::TestTheInstallerLocksTheSameInodeThroughTheOneOpen`
- `tests/test_q282_transport6.py::TestTheSwitchOfKeaDhcp6::test_the_setting_is_written_through_the_one_writer`
- `tests/test_q282_transport6.py::TestTheKeyIsReadFromTheConfig`

### CFG-002 - A configuration change over the daemon's API stands only when the daemon's own answer proves it
**Rule.** A change written to a Kea daemon over its own API stands only when the daemon's `config-get` afterward carries the digest `config-set` returned AND `config-write` answered 0 (proved through the file where SSH exists); otherwise it is undone, or `needs_hands` with both digests, and a pending change (a record written before `config-set`) is settled at the next change or from the card, on Kea's own answer to a `config-set` (below), never by content alone. Kea has no compare-and-set: Jen compares `config-hash-get` with the digest its change was built from before it sets, a set that cannot be proved is never reported as done, and a `config-write` timeout is never "ok". A server's Read-only is ONE reading for both daemons (`server_is_read_only`; Q283, F1): an `off`, a value that reads as `off`, and equally a server with no write path for kea-dhcp4 (no setting or `file`, and no SSH host), where kea-dhcp6's own `config_transport6 = api` grants nothing. Only Kea's own ANSWER to a `config-set` is a proof of that set (Q283): one that got no answer is sent again, the same document, up to `SET_ATTEMPTS` times and only over the digest it was first sent over (CFG-009), the first reply Kea made is the answer, and no answer at all is `noanswer` with `needs_hands`; a digest, a canonical compare or `_carries` never stands in for it, for the change and for the undo alike. The SETTLEMENT of a pending row holds to the same rule (`_reconcile_pending`): content only chooses the question. A row whose BEFORE digest the daemon shows is removed only after the daemon accepted a `config-set` of its own `config-get` document (after a refusal that left no lease manager this is also what makes it serve again); a row whose change the daemon's configuration IS (equal to it, the defaults Kea writes out aside: CFG-010; a configuration that only carries the change is not it) has its file written only after the daemon accepted a `config-set` of the configuration it shows (one rule for both: the document sent is the daemon's own `config-get`, never the candidate; a daemon that holds a document it refused refuses it again), and is finished with the digest that set returned; a refusal or no answer leaves the row, writes nothing and says the daemon needs a person, and a restore over a row whose change the daemon shows asks the same question and supersedes a row Kea refused (`_stale_pending`). No settlement sends a set to a daemon that is no longer on Live API, that is inside an investigation session or the host's restore window, that the gate is closed for, or whose document the API-only guard refuses (`_settlement_waits`); the switch of a daemon TO Live API is the one caller that settles a row of a daemon whose stored mode is not Live API (`pending_block(..., switching_to="api")`, `kea_transport_switch.switch`). An API write is refused when it would change a control socket, a hook library or Jen's TLS material (those go through the file path), when no probe has been read and allowed on the server's card, and while a refused `config-write` is remembered.
**Established.** Q212. Q224 (AJ19: a `config-set` that answers no digest is proved by CONTENT at step (7); until Q283 a set with no answer was too). Q225 (AK4: the `unverified` sentence names the check that fired; AK17: a file with no section is not the daemon's; the kea-compat row `test_14` asks the daemon itself whether the file it wrote mirrors `config-get`). Q226 (AL27: a refusal before the send that needs hands for an EARLIER change says `sent: False`). Q227 (AM14: a rollback over the API that RAISED was reported as a server that still has the new configuration - what was sent is not known, and the line says `ROLLBACK_NOT_KNOWN`). Q228 (AN21: a File over SSH target whose restore raised is not known either, and the line says `RESTORE_NOT_KNOWN` - `raised` was read for an api target only; AN20: a running configuration that is not an object has its own sentence at the top level, where `_section` answers `{}`). Q282 (T11: a refused `config-set` is followed by the previous configuration sent again and proved by the daemon's own `config-get`, because a refusal can leave no lease manager or the NEW document, measured on the three versions; kea-dhcp6's `server-id` is never changed over the API, since a `config-set` that carries an identifier replaces the persisted DUID, measured likewise; and since Q283 (R4) the same `server-id` is the one the proof's walk reads as the same: the identifier without its case, `enterprise-id` and `time` unsaid at the value the daemon writes out, `_same_server_id`; kea-dhcp6 takes the SAME path by parameter: `SERVICE_KEY` holds `dhcp4` and `dhcp6`, the nine steps, the digest guard, the undo and the pending record are one implementation for both, each daemon is proved by ITS OWN daemon's `config-get`, and a write of one daemon never asks the other's address: the fake of the other daemon at the server's other address is asked nothing; a stand-in fake is what the unit run uses, and what a real kea-dhcp6 does was measured beside kea-dhcp4 on 3.0.5, 3.2.1 and 3.3.4 and is held by `tests/kea_compat/test_q282_writes.py`). Q283 (D2; the pass on 7.4.0-beta.3, rows R1 = C7 = C2, C3 and C4: T11's undo was called proved by a `config-get` that equals the previous configuration when the undo's own `config-set` had got no answer, and after a refusal that leaves the old document and no lease manager that compare is true BEFORE any undo arrives; the forward set with no answer was called `set-failed` on the same compare and carried on to `config-write` when the daemon showed the candidate, which a refusal at the D2 client's start also leaves. The one rule replaced all three: `_set_until_answered` is the one sender, `_undo` is true only when Kea answered the undo's set with success, and `_after_a_set_without_an_answer` compares nothing. A review of that rule inside Q283: the pending row a `noanswer` leaves was settled by content two minutes later by the Plan of the next change - a row was removed as "never reached the daemon" while the daemon showed the old digest and had no lease manager, and a document Kea had refused was written to the file because the daemon carried it; measured on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 through Jen's own routes. `SET_ATTEMPTS` is 2 so that a settlement's set and the change's own end inside one request).
**Enforced at.** `jen/services/kea_api_config.py` (`apply`: the nine steps; `_set_until_answered`, `_undo`, `_after_a_set_without_an_answer`; `_reconcile_pending`, `_settlement_waits`, `_stale_pending`; `probe_gate`; `remember_refusal`), the change set's per-target transport (`kea_changeset._transport`, the commit order and the dispatch of every revert), the one change lock (`kea_changeset.change_lock`), `jen/services/kea_api_config.py` (`declared_transport(server, service)`, `SERVICE_KEY`).
**Tests.**
- `tests/test_kea_api_config.py` (`TestApplyInOrder`, `TestConflictSendsNothing`, `TestTheApiOnlyGuard`, `TestSetFailedLeavesTheDaemon`, `TestWriteFailedIsUndone`, `TestAWriteTimeoutIsNeverOk`, `TestASetTimeoutIsAsked`, `TestUnverifiedIsNotUndone`, `TestThePendingRecord`, `TestASettlementAsksKeaWithASet`)
- `tests/test_q282_transport6.py::TestOnlyAnAnswerToAConfigSetIsAProof`
- `tests/test_q282_transport6.py::TestASettlementAsksTheDaemonItSettles`
- `tests/test_kea_changeset_transports.py` (`TestMixedTargets`, `TestOneChangeAtATime`, `TestTheCallersDoNotChange`)
- `tests/test_kea_api_probe.py` (`TestTheGate`, `TestARefusedWriteIsRemembered`)
- `tests/test_transport_switch.py`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestASetWithoutADigestIsProvedByContent`
- `tests/kea_compat/test_config_write.py::test_14_the_file_kea_wrote_mirrors_config_get`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestTheUnverifiedSentenceNamesTheCheckThatFired`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestARefusalBeforeTheSendSaysSo`
- `tests/test_a_page_carries_only_what_it_names.py::TestARollbackThatRaisedIsNotKnown`
- `tests/test_a_secret_stays_with_its_destination.py::TestAFileRestoreThatRaisedIsNotKnown`
- `tests/test_q282_transport6.py` (`TestApplyInOrder`, `TestConflictSendsNothing`, `TestTheApiOnlyGuard`, `TestTheMarkerIsKeaDhcp4s`, `TestSetFailedLeavesTheDaemon`, `TestWriteFailedIsUndone`, `TestAWriteTimeoutIsNeverOk`, `TestThePendingRecord`) - each for BOTH daemons
- `tests/test_q282_transport6.py::TestTheChangeSetOverTheApi`
- `tests/test_q282_transport6.py::TestAnUpgradedServerWritesKeaDhcp6OverSsh`
- `tests/test_q282_transport6.py::TestARestoreOverTheApi`
- `tests/test_q282_transport6.py::TestARefusedSetIsFollowedByThePreviousConfiguration`
- `tests/test_q282_transport6.py::TestTheServerIdOfKeaDhcp6IsNotChangedOverTheApi`
- `tests/test_q282_transport6.py::TestTheTransportOfKeaDhcp6`
- `tests/test_q282_transport6_routes.py::TestEveryIpv6WriteRouteOverTheApi`
- `tests/test_q282_transport6_routes.py::TestAMixedSetOfAnApiServerAndAFileServer`

### CFG-003 - A consent is given on the switch, for the facts whose time the form carries, by a superadmin with a recent confirmation; the gate's table is the oracle
**Rule.** The act of accepting what a switch to Live API changes (Kea rewrites the file in its own format; an endpoint with no authentication; a file edit discarded; no SSH so no include) is the POST that switches, not a click that reads: it is a superadmin's, it needs a recent confirmation of the password, it is given for the readiness check whose time (`probe_at`) the form carries - a check that ran again since is refused - and `kea_api_config.consent_gap` is the one table that says which consents the facts call for, asked by the switch, by the gate every change meets and by the card that offers the boxes. A consent is never recorded by the readiness check, and only the consents the facts call for are recorded (`consents_called_for` is the one table: a box the form sent that the facts never asked for is dropped and named, so it can never cover a fact that appears later). A consent of any kind - whatever the target - is given for the readiness check whose time the form carries, and a stored result that names no endpoint (`bound` absent) is checked again, never taken for the current one.
**Established.** Q216 (AA1), Q217 (BG2) and Q218 (AC4, AC6, AC18). Q224 (AJ6: a discard that found nothing to discard is never left on record; AJ7: the note about Config history is for a server with a file). Q282 (a consent is given PER DAEMON: kea-dhcp4's readiness check, consents and remembered refusal are the settings record `config_transport_probe:<id>` and kea-dhcp6's are `...:<id>:dhcp6`, built in one function; a consent given for one opens nothing for the other, the switch and every route of the card take a `service`, and `dhcp6` is a 404 while IPv6 is off).
**Enforced at.** `jen/routes/settings/kea_transport.py` (`switch_kea_transport`: `probe_at`, the step-up), `jen/services/kea_transport_switch.py` (`_to_api`), `jen/services/kea_api_config.py` (`consent_gap`, `consents_called_for`, `probe_gate`), `jen/services/kea_api_config.py` (`probe_key`, `_bound(server, service)`), `jen/services/kea_transport_switch.py` (`switch(service=)`), `jen/routes/settings/kea_transport.py` (`_daemon`).
**Tests.**
- `tests/test_kea_transport_routes.py` (`TestAConsentIsAnActNotAClick`)
- `tests/test_kea_consent.py` (`TestTheTenStateTable`)
- `tests/test_write_mode_card.py` (`TestTheCardIsOneChoice`, `TestAnAdminAndAViewerSeeTheHeader`, `TestOneEnabledInputPerConsentNamePerForm`)
- `tests/test_transport_switch.py`
- `tests/test_transport_switch.py::TestToApi::test_a_consent_the_facts_never_called_for_is_not_recorded`
- `tests/test_kea_transport_routes.py::TestAConsentIsAnActNotAClick::test_probe_at_is_checked_for_every_act_that_carries_a_consent`
- `tests/test_kea_consent.py::TestAStoredResultThatNamesNoEndpointIsCheckedAgain`
- `tests/test_kea_changeset_transports.py::TestAnAdminIsNotToldAHostFactByAChangeSetLine`
- `tests/e2e/test_write_mode_journeys.py::test_a_box_in_the_hidden_panel_is_not_a_consent`
- `tests/test_transport_switch.py::TestToApi::test_the_stored_facts_after_the_switch_are_the_facts_after_its_write` (Q219: a consent is never recorded over facts the act itself changed, and a used-up one is never left on record)
- `tests/test_kea_transport_routes.py::TestATickWithoutAStoredResultNamesTheCheck`
- `tests/test_write_mode_card.py::TestNoConsentBoxWithoutAStoredResult`
- `tests/test_write_mode_card.py::TestTheConsentValueIsOneConstant`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestADiscardThatFoundNothingIsNotRecorded`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestTheNoteIsForAServerWithAFile`
- `tests/test_q282_transport6.py` (`TestTheGate`, `TestTheProbeIsBoundToItsEndpoint`, `TestTheTwoRecordsNeverReadEachOther`, `TestTheProbeKeyIsOne`, `TestTheSwitchOfKeaDhcp6`)
- `tests/test_q282_transport6_routes.py::TestTheCardOfKeaDhcp6IsASuperadminsAndIpv6Only`

### CFG-004 - A file is the daemon's configuration when the daemon loaded it after it was written, or it is Jen's own rendering or the file the Plan proved; a model of Kea's defaults never decides
**Rule.** Whether the file on a Kea host may be replaced by the daemon's `config-write` is answered by facts the host and the daemon give themselves, never by a model of Kea inside Jen (`file_proof`, the one definition): the file's sha256 is the newest `rendering` row's - the file Kea itself wrote after a change over the API (R); or it is byte for byte the file the Plan proved before any `config-set` (P); or the daemon last committed a configuration at or after the file was written - the host's one clock: `mtime <= now - reload`, from helper build 22's `config-loaded` - or, where the file was written in the second Kea started, by the two moments exact: the file's last change before the moment the daemon wrote its pid file, which Kea does before it opens its configuration and never again, that process being the one that answered `status-get` and its last commit its start (Q291, E21: `_started_after_the_file`; helper build 28 answers `file_ns` and `started_ns`, the second from the pid file's `mtime` and only where that file is Kea's own; the whole seconds refused a healthy server there until a second restart, and an edit after the start is still refused; where the file's rounded second equals the second of that load the exact times decide alone, because Kea opens its file at the end of one second and commits in the next and an edit between the two rounds up to the commit: `_loaded_since`, except where the file's `ctime` is a later second than its `mtime`, since the exact time is then that of a change of owner or mode, which Jen's own "let Kea write its file" makes, and the whole seconds decide as before; the limits: where Kea needs whole seconds between opening its file and its first commit, an edit in an earlier one of them reads as older than the load; the pid file must be as old as Kea says it is itself, give or take two whole seconds, so where somebody touches that file by hand less than three seconds after the start, an edit made between the two is taken for one Kea read; a host's clock set back after the start makes a later edit look earlier, here as for every time in this rule; a second Kea started by hand from a file of the same base name in another
directory has the same pid file, and which file a daemon was started from is not in it, so its start is not told from that of the packaged one; and a Kea with its pid files elsewhere (`KEA_PIDFILE_DIR`), or a helper before build 28, keeps the whole seconds) - AND the file is in the daemon one way (a reload that did not take is not a load) AND no change of Jen's is pending (then the daemon's last commit is Jen's own `config-set` and the time proves nothing) (L). The time is not asked where the file is, byte for byte, the one Jen read in the daemon right after a reload that investigation logging caused, and the daemon has committed nothing since (Q291: `_reloaded`, the record `note_the_reload` writes, for the commit the one who made the reload named and no other, whoever made that commit: the file is still compared with what the daemon shows at every use, which is all that is asked of any file older than the last load, and an option the daemon shows with no value is the witness's question and has no record here: CFG-017; the helper answers a file's time rounded up and Kea counts whole seconds, so a file written and loaded within one second read as written after its load, and a session of logging left a Live API server refusing changes until Kea restarted). The same record is written where a turn-on of logging did not take and Jen put the file back (E20: `note_the_put_back`): the file has the content the turn-on's own question proved before the write, and one reading shows the daemon still at the commit it had then, so nothing is recorded where the daemon took anything meanwhile, where the content is another, or where the file was not proved before. Its `mtime` is the time asked here, not its `ctime`: an owner or a mode that changed moves `ctime` and no content, and Jen's own `allow-config-write` is such a change; that an older copy with its old time stands there is seen where it says something the daemon does not run (one way, as above: a copy that only lacks something is taken, and the `config-write` puts it back), and what the daemon does not show is the witness's question, with the ways of putting a file there that no time shows (CFG-017). In that order; none of them is a refusal that prints both times. A file that cannot be read, or a host that cannot say, is never overwritten without the named consent. The comparison with Kea's written-out defaults never decides whether the file may be REPLACED: there it names a path in the sentence, best effort, and decides nothing (whether Kea may be made to READ its file is another question, and there it can only refuse: INV-016), and the verdicts are identical with the vector absent and with every key a default. A section that is empty, or is not an object, is not the daemon's configuration and mirrors nothing (Q225, Q226).
**Established.** Q217 (AB6, AB8), Q218 (D1), Q219 (AD1, AD20, AD21: the third kind - built-in, inherited, derived - a recording cannot tell apart; the fourth patch to a model is the proof). Q225 (AK17: an EMPTY section is never carried vacuously - a combined file holding only `Dhcp6` under a dhcp4 `kea_conf` was proved `loaded` and a change set sent it `config-set` and `config-write`). Q226 (AL29: a section is an OBJECT - a string or a number on both sides is no agreement). Q227 (AM13, AM28: a configuration that is not an object - a list, a string, a number - has no section, on either side and in every caller; and a daemon that answered with one is named as the daemon, before the file is asked). Q282 (kea-dhcp6's file is proved by the daemon's own clock too: helper build 23's `config-loaded` asks the control socket of the SERVICE's own section; a helper below build 23 proves nothing for kea-dhcp6 - the proof is made as for a host with no `config-loaded` - because build 22 read `Dhcp4` only and answered `daemon: null` for every kea-dhcp6.conf; run with the helper file itself against a real kea-dhcp6 on 3.0.5, 3.2.1 and 3.3.4, whose `status-get` carries `reload` as kea-dhcp4's does).
**Enforced at.** `jen/services/kea_api_config.py` (`file_proof`, `compare`, `_ask_the_file`), `jen/services/kea_host.py` (`read_config_proof`), `jen-kea-helper` (`op_config_loaded`, build 22), `jen/services/config_revisions.py` (`latest_rendering`), `jen-kea-helper` (`op_config_loaded`, `_control_socket(service=)`, build 23), `jen/services/kea_host.py` (`helper_reads_dhcp6_clock`).
**Six layers of the record of a reload (`kea_reload_loaded:<server id>:<service>`, Q291).** Live: `_reloaded`, asked by `file_proof` before the times, compares the file's sha256, Kea's process id and commit number
and the second of its start with one reading of the host as it is now (`TestAReloadIsAskedFirst::test_that_record_answers_for_that_file_and_that_commit_only`). Persisted: one row of `settings` for each server and
daemon, written by `note_the_reload` (`::test_a_file_loaded_in_the_second_it_was_written_is_one_the_daemon_has_loaded`, whose control has no record) and, in the same shape, by `note_the_put_back` after a turn-on that
did not take (`TestATurnOnThatDidNotTakeLeavesNoLock`), and by nothing else (`_store_loaded`). Derived: the proof's answer "loaded" and the refusal of the next
change; no page reads the record itself (`TestAReloadIsAskedFirst::test_that_record_answers_for_that_file_and_that_commit_only`, whose end asks the proof itself). Delivered: nothing is sent about it. Restored: a settings table from a backup names a
file and a commit the daemon may no longer have, and then answers nothing, whichever of the two wrote it (`TestASettingsTableFromABackup`). Exported: the backup carries it with the rest of `settings`; it holds a digest, numbers and a time, and the
support bundle leaves it out (`TestWhereTheSettingsTableGoes`).
**What stays open, registered (Q291).** The record of a reload is named by the time of one of Kea's statistics, so a `statistic-reset` of it, or `statistic-reset-all`, after a session ends the record: a file written and
loaded within one second then reads as newer than the load again, and the server is refused until Kea restarts. Where SSH fails right after a change's `config-write`, Jen has no `rendering` row for the file Kea wrote:
the change says so (`FILE_NOT_READ_BACK`), and the next one is refused as for a file the daemon has not loaded, until Kea restarts. A Kea file whose time lies ahead of its host's clock is not loaded by a restart in this
rule either, and the refusal names the way out (`_file_ahead`).
**Tests.**
- `tests/test_q291_o_witness.py::TestAFileOfAClockThatWasSetBack`
- `tests/test_kea_api_config.py::TestFileProofOrder::test_a_rendering_row_answers_for_its_own_file_only`
- `tests/test_kea_api_config.py::TestTheProofIsTheDaemonsOwnAnswer`
- `tests/test_kea_api_config.py::TestFileProofOrder`
- `tests/test_q291_o_witness.py::TestAReloadIsAskedFirst`
- `tests/test_kea_api_config.py::TestTheModuleIsTheOneSender`
- `tests/test_kea_api_config.py::TestADeletionIsADifference`
- `tests/test_kea_api_config.py::TestAScalarIsJudgedByItsValueToo`
- `tests/test_kea_helper.py::TestConfigLoadedOp`
- `tests/test_kea_host.py::TestReadConfigProof`
- `tests/test_q291_o_witness.py::TestATurnOnThatDidNotTakeLeavesNoLock`
- `tests/test_q291_o_witness.py::TestAFileWrittenInTheSecondKeaStarted`
- `tests/test_config_revisions.py::TestLatestRendering`
- `tests/kea_compat/test_config_write.py::test_13_the_daemons_own_load_time` (the clock's own facts, per Kea minor)
- `tests/system/test_boundaries.py::test_24_a_hand_edit_without_a_reload_is_refused_and_the_edit_survives`
- `tests/system/test_boundaries.py::test_25_a_hand_edit_the_daemon_reloaded_is_accepted_and_rendered`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestAFileWithNoSectionIsNotTheDaemons`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestASectionIsAnObject`
- `tests/test_kea_api_config.py::TestKeaWritesItsDefaultsOut` (Q228, F1: a file that says `dhcp-socket-type: raw` is carried by a daemon that reports no socket type - `OMITTED_AT_DEFAULT`'s third key, found on the first real server to walk the card)
- `tests/kea_compat/test_config_write.py::test_15_what_config_get_omits_at_its_default` (what each Kea minor reports for the `interfaces-config` keys written at their default)
- `tests/test_a_page_carries_only_what_it_names.py::TestAConfigurationThatIsNotAnObjectHasNoSection`
- `tests/test_q282_transport6.py::TestTheProofIsTheDaemonsOwnAnswer`
- `tests/test_q282_transport6.py::TestTheHelpersBuildReachesTheProof`
- `tests/test_kea_helper.py::TestConfigLoadedForKeaDhcp6`
- `tests/test_q291_o_witness.py::TestAReloadNobodyCanSign`
- `tests/test_q291_u_stored_records.py::TestASettingsTableFromABackup::test_the_file_record_of_an_earlier_reload_is_not_believed`
- `tests/test_q291_u_stored_records.py::TestWhereTheSettingsTableGoes`

### CFG-005 - A `config-write` is sent only after the file it replaces has been read into Config history and proved: the daemon loaded it, it is Jen's own rendering, or it is the file the Plan proved
**Rule.** The daemon's `config-write` renders ITS configuration over the file on its host, so whatever the file carries that the daemon never loaded is destroyed. It is therefore sent only by `kea_api_config` (`_send_write`, the one sender), and only after `_ask_the_file`, which is `file_proof` and nothing else: on a server with an SSH host the file is READ (capturing: an edit is an `external` row in Config history before it can be lost) and proved (CFG-004). A `none` is refused with the times and the path (`unloaded-edit`, nothing sent) unless `discard_file_edit` was given on THIS act and the facts called for it; a file that cannot be read is refused with or without it. The Plan proves BEFORE any `config-set` and carries the proved file's sha256 as `planned_sha`; `apply` records it in the pending row and step (6) checks the file is still that one (or Jen's own rendering); a settlement of a pending change (the Plan's, and *Settle it now*) writes only over the file the row's `file_sha256` names, and a row that carries none - an earlier release wrote it - is refused with the restart sentence. A caller with no Plan (a restore, an import) proves the file itself before anything is sent.
**Established.** Q218 (AC1, AC2, AC14), Q219 (AD1). Q223 (AH2: a rollback whose forward change had no rendering row sent its `config-set` and was refused at its file, so the daemon went back and the file kept the change; a rollback now proves step (6) against the file it found when that file says what the daemon runs - a hand edit is still refused - and the row it leaves names the box before the restart). Q224 (AJ2, AJ3, AJ9: the rollback's ask is asked both ways - `mirrors`, two renderings of one configuration, a key deleted from the file is a hand edit; a rollback whose file is not proved is refused BEFORE its `config-set`, so the daemon and its file both keep the change and no row is left that a settlement could accept by proof (P)). Q225 (AK6: a discard ticked over a file that could not be read is a REFUSAL, never 'nothing to discard'; AK5: every one-state rollback refusal reads still-new). Q226 (AL28: the audit line names a discard only when the write discarded one, in every direction). Q227 (AM11, AM12: the sentence and the audit row named a discard from the consent that was TICKED, not from the write that was sent - a refused write followed by a proof that holds, and a file that no longer carried an edit, both name no discard; the consent is recorded only when the write discarded one). Q282 (kea-dhcp6's `config-write` asks the same question: `_ask_the_file` is `file_proof` for either daemon and `_send_write` is still the one sender; a kea-dhcp6 file written over a hand edit sends nothing).
**Enforced at.** `jen/services/kea_api_config.py` (`write_file`, `_ask_the_file`, `_send_write`, `_reconcile_pending`, `apply` steps (3) and (6)), `jen/services/kea_changeset.py` (`_unloaded_edit`: the Plan's proof), `jen/services/kea_transport_switch.py` (`_to_api`, `_to_file`: the only callers that pass `discard`).
**Tests.**
- `tests/test_kea_api_config.py::TestWriteFileAsksTheFile`
- `tests/test_kea_api_config.py::TestTheLiveBranchWaitsOnTheFile`
- `tests/test_kea_api_config.py::TestApplyAsksTheFileAtStepSix`
- `tests/test_kea_api_config.py::TestTheModuleIsTheOneSender::test_every_write_file_caller_is_one_of_three_and_none_passes_a_before`
- `tests/test_kea_api_config.py::TestTheModuleIsTheOneSender::test_config_write_has_one_sender_and_it_is_asked_first`
- `tests/test_kea_changeset_transports.py::TestThePlanProvesAndTheWriteChecksTheProofHeld`
- `tests/test_kea_api_config.py::TestAnOwnWriteIsNotChangedOutsideJen`
- `tests/test_transport_switch.py::TestToApi::test_a_discarded_edit_is_in_config_history_before_the_write`
- `tests/test_transport_switch.py::TestToApi::test_api_to_api_records_and_does_not_render`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestARollbackPutsTheFileBackToo`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestARollbackIsRefusedBeforeItsSet`
- `tests/test_kea_api_config.py::TestTheModuleIsTheOneSender::test_file_in_daemon_is_asked_by_the_proof_and_by_apply_only` (`mirrors` has one caller)
- `tests/test_the_mode_is_part_of_the_strictness.py::TestADiscardOverAnUnreadableFileIsRefused`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestEveryOneStateRollbackResultIsBucketedAsStillNew`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestTheAuditLineNamesADiscardOnlyWhenOneWasMade`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheSentenceAsksTheWrite`
- `tests/test_transport_switch.py::TestToFile`
- `tests/test_q282_transport6.py::TestTheProofIsTheDaemonsOwnAnswer::test_a_write_over_a_hand_edit_sends_nothing`

### CFG-006 - A pending or damaged revision is the record of a change the daemon may be running: its write precedes the send, its finish precedes `ok`, the prune never removes it, no reader takes it for the last known state; there is one per server, and it carries the file the Plan proved
**Rule.** A change over the API is recorded as a `pending` revision BEFORE `config-set` and turned into the daemon's own record once the daemon proves it. A record that cannot be WRITTEN - the store refused the row, raised, or already holds a pending row for that server and service - stops the change with nothing sent (`unreadable`); a record that cannot be FINISHED is not `ok` (`unverified`) and the row is not discarded - it is the one record of what the daemon runs, and the next change or *Settle it now* finishes it (since Q283 on Kea's answer to a `config-set` of the change, CFG-002, never by content alone); a settlement whose finish fails is not settled. At most ONE pending row exists per (server, service) and the STORE keeps it so (`record` answers None for a second); a restore over a live one is refused ("settle the unresolved change first") and over a stale one supersedes it, and a row the daemon carries is live only when Kea accepts the configuration the daemon shows, sent again: one Kea refuses is stale (Q283, CFG-002). The row carries `file_sha256`, the file the Plan proved, which the settlement checks. The retention prune never deletes a `pending` or `damaged` row and does not count one among the rows kept; `latest`, `latest_of_kind` and `by_digest` never return one, so no reader compares the daemon with a digest a damaged row kept. A service section that is no object is a damaged row, not an unresolved candidate.
**Established.** Q218 (AC3, AC5, AC24, AC28; hypothesis D of Q217's second pass), Q219 (AD5, AD9, AD18). Q224 (AJ1: a NEGATIVE measured age - the database's clock stepped back since it stamped the row - is old, never in progress). Q282 (the pending record is one per (server, DAEMON): kea-dhcp6's is its own, and one daemon's unsettled change never blocks the other's).
**Enforced at.** `jen/services/kea_api_config.py` (`apply` steps (3) and (9), `_reconcile_pending`, `_pending_candidate`, `_stale_pending`, `_capture`, `api_daemon_differs`), `jen/services/config_revisions.py` (`record`, `prune`, `latest`, `latest_of_kind`, `by_digest`).
**Tests.**
- `tests/test_kea_api_config.py::TestTheRecordIsAPreconditionOfTheSendAndOfOk`
- `tests/test_kea_api_config.py::TestAPendingOrDamagedRowIsNeverTheLastKnownState`
- `tests/test_kea_api_config.py::TestAStoreThatRaisesAtStepThreeIsUnreadable`
- `tests/test_kea_api_config.py::TestARestoreOverALivePendingChangeIsRefused`
- `tests/test_kea_api_config.py::TestLiveNotYetInItsFileIsTheLine`
- `tests/test_kea_api_config.py::TestADamagedPendingRecord`
- `tests/test_config_revisions.py::TestPruneKeepsTheRecordOfAChange`
- `tests/test_config_revisions.py::TestPruneKeepsTheRecordOfAChange::test_latest_skips_pending_and_damaged`
- `tests/test_config_revisions.py::TestOnePendingRowPerServer`
- `tests/test_migrations.py::TestMigration38RevisionsFileSha256`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestANegativeAgeIsOld`
- `tests/test_q282_transport6.py::TestThePendingRecord`

### CFG-007 - The write gate is a read: no page asks Kea or a host to print it, the write path re-reads a stored fact before it asks, and the way out a refusal names is one a control offers
**Rule.** `kea_api_config.probe_gate` is a settings read and pure rules. It never asks Kea, never asks a host and never writes the stored result, because every page derives the Live API badge from it. The write path refreshes before it asks (`refresh_if_stale`: facts older than a day, and a stored `agree` of False), the stored result is one snapshot with one time, and the file is judged in one place, live, by `file_proof`. A refusal names a way out a control offers: with a change unsettled that is a restart of Kea or the box beside *Settle it now* (`settle_pending(discard=True)`), never the card's discard, which the switch refuses while a change is unsettled; a file that cannot be read is never overwritten. A stored time the gate cannot take for a check this box made - unreadable, or in the future - closes it and is re-read by the write path like an old one (Q222, AG5). One change re-reads once: the Plan's re-read is the change's and `apply(refreshed=True)` is its word (AG6). The box beside *Settle it now* is the operator's word on the file whatever it holds, so it reaches the sender for a row that carries no planned file too; such a file is judged by `_ask_the_file` like any settlement's (AG3). The switch-to-File refusal names the box only when the card shows it (AG7).
**Established.** Q221 (AE8, AE9, AE10: Q219 E1's live proof sat inside the gate, so a page a viewer can load made an SSH read and a `config-get` and wrote the stored result; AE11: every control refused in a circle). Q222 (AG3, AG5, AG6, AG7). Q223 (AH1: a pending row's age was Jen's clock against the database host's stamp, so a database a day ahead made every reader say "in progress" for a day - the store measures the age by its own clock; AH4, AH5: the refusals name the box by the label the card prints and say how a Read-only server's card reaches the readiness check; AH6: a switch whose rendering row was refused says so; AH9: the stored result is bound to all four identity keys, and a two-key result is checked again). Q282 (the gate of kea-dhcp6 is a read too: `probe_gate(server, service="dhcp6")` reaches nothing remote - `dhcp6_address` is a dict read - and Health's `kea6_write_gate` row, absent while IPv6 is off, reads it).
**Enforced at.** `jen/services/kea_api_config.py` (`probe_gate`, `refresh_if_stale`, `apply` step (1b), `settle_pending`, `_reconcile_pending`, `file_proof`'s sentence); `jen/services/kea_changeset.py` (`_run_change_unlocked`, the Plan); `jen/routes/settings/kea_transport.py` (`settle_pending_change`); `jen/services/health.py` (`_kea_write_gate`), `jen/services/health.py` (`_kea6_write_gate`).
**Tests.**
- `tests/test_the_gate_is_a_read.py::TestTheGateReachesNothingRemote`
- `tests/test_the_gate_is_a_read.py::TestTheHealthRowsOfTheGateReachNothingRemote`
- `tests/test_the_gate_is_a_read.py::TestTheGateAnswersFromTheStoredResult`
- `tests/test_the_gate_is_a_read.py::TestTheWritePathRefreshesBeforeItAsks`
- `tests/test_the_gate_is_a_read.py::TestHealthSaysWhatItKnowsAndWhen`
- `tests/test_the_way_out_is_offered.py::TestSettleItNowOffersBothWaysOut`
- `tests/test_the_way_out_is_offered.py::TestTheCardCarriesTheBox`
- `tests/test_kea_transport_routes.py::TestTheSettleRouteWorksUnderTheLockAndIsAudited`
- `tests/test_the_gate_is_a_read.py::TestAStoredTimeInTheFutureIsNotFresh`
- `tests/test_the_gate_is_a_read.py::TestOneChangeOneReRead`
- `tests/test_the_way_out_is_offered.py::TestARowWithNoPlannedFileTakesTheBox`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestARowIsAgedByTheClockThatStampedIt`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestTheRefusalNamesTheBoxByItsLabel`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestTheSwitchSaysWhenTheRenderingRowWasRefused`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestTheStoredResultIsBoundToTheFileToo`
- `tests/test_transport_switch.py::TestTheRefusalNamesAControlTheCardOffers`
- `tests/test_q282_transport6.py::TestHealthAndTheDoctorSayKeaDhcp6`
- `tests/test_the_gate_is_a_read.py::TestTheGateReachesNothingRemote`

### CFG-008 - A document Jen sends over the API is one Kea accepts: an edit of a lifetime moves the bounds Kea rendered with it, and a file the daemon loaded is judged by what the daemon reports of it
**Rule.** `config-get` writes `min-` and `max-` valid (kea-dhcp6 also preferred) lifetimes into each subnet equal to the lifetime, and `config-set` refuses a document whose lifetime alone changed. `kea_config_edit._set_lifetime` is the one function an edit writes a lifetime through (`patch_subnet4`, `patch_subnet6`): both bounds of the SAME object that equal the old value move with it, any other bound is the operator's and is left for Kea to judge. A file the daemon loaded is the daemon's configuration when what it says is carried by what `config-get` reports, with the four renderings Kea does to a hand-written file read as the same text: the capitals of `server-id.identifier`, a `comment` moved into the SAME object's `user-context` (never inside a `user-context` or a hook library's `parameters`, which Kea keeps as written: Q283, C11), a pool that is exactly a prefix, and (in the reverse question only) the `name` or `code` Kea adds to an option and the lifetime bounds equal to the lifetime in force. Kea's written-out defaults are recorded per minor AND per service (`kea_defaults_` and `kea_defaults6_`); a service never reads the other's.
**Established.** Q282 (T12, T13: a measurement of lifetimes over the API found the refusal; the real run on 3.0.5, 3.2.1 and 3.3.4 showed it in kea-dhcp4 on a stable release too, and a hand-written kea-dhcp6 file in lower case, with a `comment` or with a prefix-shaped pool, read as "the daemon runs another configuration"). Q283 (C11: the move of a `comment` was allowed at every depth, so a file whose `user-context` says `comment` read as carried by a daemon whose `user-context` holds a `user-context` with it).
**Enforced at.** `jen/services/kea_config_edit.py` (`_set_lifetime`); `jen/services/kea_api_config.py` (`_case_insensitive`, `_comment_moved`, `_kept_verbatim`, `_same_pool`, `_option_key_derived`, `_BOUND_OF`, `load_vector`, `defaults_for`).
**Tests.**
- `tests/test_q282_lifetimes.py::TestJensEditNowMovesTheBoundsWithTheLifetime`
- `tests/test_q282_lifetimes.py::TestEveryWriterOfALifetimeIsAccountedFor`
- `tests/test_q282_defaults6.py::TestAHandWrittenFileTheDaemonLoadedIsTheDaemonsConfiguration`
- `tests/test_q282_defaults6.py::TestTheThreeRules`
- `tests/test_q282_defaults6.py::TestTheVectorsAreKeptPerService`

### CFG-009 - A `config-set` is sent a second time only over the digest it was first sent over, and a settlement asks the digest again immediately before its set
**Rule.** Kea has no compare-and-set, so between Jen's read of a daemon's digest and its `config-set` another client can change the daemon, and Jen's set then writes that change over. The window is made one request wide and no wider. `_set_until_answered` takes the digest the document was built over (`expect_hash`) and asks `config-hash-get` before EVERY attempt after the first: the same digest, and the set is sent again; another digest, or no answer to the question, and nothing more is sent - the reply says `stopped`, the change is `unverified` with `needs_hands` and both digests, its pending record stays, and no `config-write` follows. (A set that arrived and lost its answer shows another digest too, and Jen cannot tell the two apart: it stops there as well, and the settlement, which asks Kea, finishes the record.) The undo is held to the digest it read before its first attempt, or the one before the change. A settlement's own set, and the question a restore asks over a pending record, go through `_set_if_unchanged`: the digest is asked again immediately before the set, after the guards, and a daemon that changed since the settlement's `config-get` is sent nothing and the record stays. What remains is the time of one request, between `config-hash-get` and `config-set`; `docs/ARCHITECTURE.md` 3.17 and `docs/troubleshooting.md` say so.
**Established.** Q284 (the pass on Q283, FK 1 and 2: on a real kea-dhcp4 and kea-dhcp6 3.0.5 another client's `config-set` made between two attempts, or between a settlement's read and its set, was written over, and the line said Kea "accepted its own configuration again").
**Enforced at.** `jen/services/kea_api_config.py` (`_set_until_answered`, `_set_if_unchanged`, `_stopped_sentence`, `_after_a_set_without_an_answer`, `_undo`).
**Tests.**
- `tests/test_q284_settlement.py::TestASecondAttemptAsksTheDigestFirst`
- `tests/test_q284_settlement.py::TestASettlementAsksTheDigestAgainBeforeItsSet`
- `tests/test_kea_api_config.py::TestASetTimeoutIsAsked`
- `tests/test_kea_api_config.py::TestASettlementAsksKeaWithASet::test_every_caller_of_the_one_sender_of_config_set`

### CFG-010 - A settlement says finished only of a daemon whose configuration IS the change, judges the server as it is inside the change lock, and never leaves a record no control can settle
**Rule.** Four parts of one promise: a pending record is closed only on what is true when it is closed. (1) "Finished" means EQUAL: `_is_the_change` asks the walk in both directions - everything the change says is in the daemon, and everything the daemon runs is in the change or is one of the defaults Kea writes out for its version, or is an empty list or object (a real kea-dhcp4 writes `option-data: []` into a class, which its vector does not list; nothing a change took away is left in an empty one). A daemon that carries the change and something else (what a change took AWAY and never arrived, what somebody added since) is unresolved, nothing is sent and nothing is written, and the line names the first key the daemon runs that the change does not say; with no record of that version's defaults Jen says so. Both say Jen cannot tell and name the comparison by hand; the vector only narrows what may be finished, and Kea's answer to a `config-set` is still what finishes it. A read never says a change "is live": Kea has not been asked. (2) The server a settlement or a switch judges is read again INSIDE the change lock (the route's second lookup; `switch(..., lookup=)`): Read-only, the write mode and the daemon's address are the ones in force when the lock is held. (3) The switch to Live API judges the consents and the readiness of THIS request before it settles a pending change, a refusal sends the daemon nothing, and the consent of that request is the settlement's (`pending_block(..., consented=True)`, given by the switch alone): after the daemon's address changed, check, consent and switch end in a settled record by the card's controls alone. A restore that did not take leaves the record of a change the daemon still shows pending. (4) Two records on the two members of one HA pair are not settled back to back: the second waits, bounded, until the first member rests in its HA state again, and otherwise stays pending with a sentence. A record younger than `PENDING_SETTLE_SECONDS` is a change in flight and gets no set.
**Established.** Q284 (the pass on Q283: FK 3, a client class detached from a subnet whose set never arrived was reported "finished" and written to the file; FK 4, a settlement that waited for the lock was sent to a server made Read-only meanwhile; FK 5 and FS, a refused switch had already sent a `config-set`, and after an address change neither Settle it now nor the switch could end the loop; FQ; reader C's C6 and C9; GE item 8).
**Enforced at.** `jen/services/kea_api_config.py` (`_is_the_change`, `CANNOT_TELL`, `_classify_pending`, `_reconcile_pending`, `_stale_pending`, `_settlement_waits`, `_pair_waits`, `apply`'s superseded record); `jen/services/kea_transport_switch.py` (`switch`, `_consents_cover`); `jen/routes/settings/kea_transport.py` (`settle_pending_change`).
**Tests.**
- `tests/test_q284_settlement.py::TestFinishedMeansEqual`
- `tests/test_q284_settlement.py::TestTheSwitchJudgesThisRequestFirst`
- `tests/test_q284_settlement.py::TestTheServerIsReadAgainInsideTheLock`
- `tests/test_q284_settlement.py::TestTheSettleRouteReadsTheServerInsideTheLock`
- `tests/test_q284_settlement.py::TestARestoreThatDidNotTakeLeavesTheRecord`
- `tests/test_q284_settlement.py::TestTwoSettlementsOnOnePair`
- `tests/test_q284_settlement.py::TestAChangeInProgressIsNotSettled`
- `tests/test_q284_settlement.py::TestNoFunctionNameInAnOperatorsLine`
- `tests/test_q285_holes.py::TestASentenceIsNeverFinished`
- `tests/test_q285_holes.py::TestTheSecondMemberWaitsAfterASettlementOfTheChange`

### CFG-011 - A `config-set` nobody answered is asked of the daemon once, and one lost reply never leaves a pair on two configurations
**Rule.** When a `config-set` gets no answer and the second attempt is withheld because the daemon's digest moved (CFG-009), the first attempt most often arrived and its answer was lost. The daemon
is asked ONCE what it runs; when that IS the change and nothing else (`_is_the_change` is True: CFG-010's equality) it is sent the document it shows, under the change lock the request already holds,
and Kea's answer to that set is the answer of the change: an acceptance is proved and written to the file, a refusal puts the previous configuration back. Anything else (the daemon shows another
configuration, cannot be read, or does not answer this set either) ends `unverified` as before, and nothing is ever sent over a document that is not the change. In a change set an api target
whose set nobody answered (the result says `unanswered`, or its pending record stays: CFG-016) is reported with a line that says NOT PROVED and what to do, never with the by-hand line for a failed rollback, which sent the operator to
undo a change that was live; a target Kea refused keeps the by-hand line, and one nothing was sent to is not listed as needing hands. A
network's subnets are compared by `id` (Kea reports them sorted, Jen appends), and a key of a subnet inside a shared network is read against the defaults recorded for a top-level subnet. A
restore that ends before anything is sent leaves the record it was to be placed over as it found it.
**Established.** Q285 (the pass on Q284: HJ, one lost reply to the second server of a pair left server 1 rolled back and server 2 running the change, "ROLLBACK FAILED"; HL 1 and 2, a subnet moved
into a network and a subnet with options added into one never settled; HX; HY).
**Enforced at.** `jen/services/kea_api_config.py` (`_ask_where_the_change_shows`, `_same_by_identity`, `_vector_path`, `apply`'s `_as_it_was`, `_pair_waits`); `jen/services/kea_changeset.py`
(`_not_proved_line`).
**Tests.**
- `tests/test_q285_changeset.py::TestOneLostReplyOnAPair`
- `tests/test_q285_walk.py::TestANetworksSubnetsAreMatchedById`
- `tests/test_q285_walk.py::TestASubnetInsideANetworkHasASubnetsDefaults`
- `tests/test_kea_api_config.py::TestSecondPassRowsOfBeta5::test_e3_a_refused_restore_keeps_the_stale_record`

### CFG-012 - A read a change depends on is asked again before its silence is believed
**Rule.** Every read the change path and the settlement depend on is asked up to three times, so that one lost reply never leaves a pair on two configurations. A page's read asks once.
**Established.** Q286 (JO, JEN-QA-016: one lost `config-get` after the write split a pair).
**Enforced at.** `jen/services/kea_api_config.py` (`READ_ATTEMPTS`, `_get_again`, `_hash_again`).
**Tests.**
- `tests/test_q286_changeset.py::TestJOOneLostReadDoesNotSplitAPair`

### CFG-013 - Making a change again is done where the server holds exactly the object asked for
**Rule.** A server that already holds exactly the subnet or shared network asked for is done there, with Kea's written-out defaults taken out of the comparison, and Jen's own list is written when the change has one write target. A server that holds a different object under that id is refused, and the add forms do not refuse an id Jen still owes.
**Established.** Q286 (KA of the pass on Q285: the way the notice offered was refused for good).
**Enforced at.** `jen/services/kea_changeset.py` (the plan loop, `owed_here`), `jen/services/kea_config_edit.py` (`Code`), `jen/routes/subnets.py` (the add forms).
**Tests.**
- `tests/test_q286_changeset.py::TestKAMakeTheChangeAgain`
- `tests/test_q286_merge.py::TestKATheAddFormAndAnIdJenStillOwes`

### CFG-014 - A File write whose answer was lost is read back before anything is said of the file
**Rule.** When the helper's `apply-config` raises, inside a change set or in a restore from Config history, that server's file is read back: a write that landed is put back with the others (a restore goes on to its restart), a file that cannot be spoken for is a stored notice that names the server, and "unchanged" is said only after two reads a few seconds apart with the helper's lock taken between them. The legacy sudo path never returns this answer.
**Established.** Q286 (KW of the pass on Q285, also in 7.3.2: one lost answer left the change in the file with no word). Q288 (MQ, MW).
**Enforced at.** `jen/services/kea_changeset.py` (`_file_state`, the commit loop), `jen/routes/servers.py` (`_restore_answer_lost`).
**Tests.**
- `tests/test_q286_changeset.py::TestKWALostFileWrite`
- `tests/test_q288_c_unproved.py::TestMWTheReadBackOfALostWrite`
- `tests/test_q288_c_restore.py::TestMQARestoreAsksWhatTheFileHolds`

### CFG-015 - A daemon's configuration is compared with the document sent in the daemon's own order
**Rule.** Kea does not keep the order of every list `config-set` sends it. Where it does not, Jen matches the entries of the two documents by what each one names (a subnet's id, a network's name, the range a pool or delegated-prefix pool names, a reservation's identifier, an option's space) before it compares them; a list Kea keeps in order is compared by position. A default Kea was recorded writing into a reservation, a class, a network or a subnet is not a difference.
**Established.** Q288 (the pass on Q286: MR, one lost reply split a pair over the order of a list; MA, a reservation with an option of its own was never settled).
**Enforced at.** `jen/services/kea_api_config.py` (`_in_the_daemons_order`, `is_default`); `jen/data/kea_defaults*.json`.
**Tests.**
- `tests/test_q288_c_order.py::TestMRTheListsKeaReturnsInItsOwnOrder`
- `tests/test_q288_c_order.py::TestMAWhatKeaWritesIntoAnObjectThatSaidNothing`

### CFG-016 - The pending record decides what is "not proved", and settling it ends what was said
**Rule.** A result that leaves a change's pending record behind says so (`record_stays`), and whether the file was written; a change set reads that, never the step that got no answer. Removing the record ends the notice and Health's row that were about it, and a notice about something that never reached the file ends with it. A server this change was never sent to, refused before its `config-set` or not reached, is not listed as needing hands for it.
**Established.** Q288 (the pass on Q286: LZ, an answered change that was not confirmed read as a failed rollback and settling it did not end the notice; MD 2).
**Enforced at.** `jen/services/kea_api_config.py` (`apply`: `_stays`, `_drop_pending`); `jen/services/kea_changeset.py` (the commit loop, `record_outcome`, `settled`).
**Tests.**
- `tests/test_q288_c_unproved.py::TestLZAnAnsweredChangeThatWasNotProved`
- `tests/test_q288_c_unproved.py::TestMD`
- `tests/test_q288_c_restore.py::TestMD2TheNoticeOfAnUnansweredRestore`

### CFG-017 - A value Kea does not report over its API is never sent back over it or written over its file, and a page says it is not reported
**Rule.** kea-dhcp4 and kea-dhcp6 answer `config-get` with an empty value for an option that holds sub-options (43, 82, 122; DHCPv6 45, 56, 66, 94, 95, 96; or one whose own definition is `empty` with an `encapsulate` space) written as raw bytes, so sending what was read would erase the bytes from the daemon and, at `config-write`, from its file. A definition of type `empty` and sub-options are no evidence that Kea reports the bytes, whether the sub-options stand at another level or at the option's own: Kea serves an option's own bytes and its sub-options together (Q291, RJ: until 7.4.4 a sub-option at the same level was taken as the reason for the empty answer, and the bytes were erased by the next change). Sub-options account for an empty option only at a place where the daemon does not show that option with no value, which is a layout being written. An option that has no value gets the same answer, and a file Kea wrote itself (`config-write`) says `""` for both, so no file Kea wrote is evidence of what the daemon holds. What a daemon holds is the last document committed to it, and Jen knows it in three cases only (Q290; Q291): the daemon's last commit is Jen's own `config-set` of a document that brought no such bytes; it is a reload of Kea's file that the Kea host made to end a session of investigation logging (at Jen's request, or by its own timer at the deadline), named by the host (Q291, the gate's H1: its helper, from build 28, reads `status-get` and `statistic-get` of one subnet's `total-addresses` or `total-nas` right after the reload it proved and answers both as `commit`; Kea's `commit()` sets that statistic again every time, so its time, in microseconds, names the commit where the whole seconds of `status-get` cannot. The helper names it only where Kea's log, read after the statistic, has exactly ONE completion line since before the signal, no line of a subnet command, and the daemon's loggers are the file's, all of them; an unreadable or rotated-away log, a level or an output that hides or holds back that line, and a file with no subnet name nothing: `commit` then has `"author": false` in the place of the statistic, from which Jen records that the daemon has read the file (CFG-004) and never whose the commit is. Jen's own `config-reload`, the one that turns logging on over the API, is always such a commit (Q291, E15): no log can be read over the API, so nobody can say that no other program's configuration came after it; Jen asks ONE `status-get` right after it and records that the daemon has read the file, and nothing else. The daemon Jen asks later must still be at that very commit, by the numbers and by the statistic's time, at the recording and at every use, and without that name nothing is recorded), of a file that has no value anywhere the daemon shows none (Q291, RE); or the daemon started from its file and has committed nothing since (the file's own entry then decides; the file is in the daemon, `file_in_daemon`, and the daemon runs no entry, such as an option or a subnet, that the file has none for). The file is the one it started from only where it came to be what it is before that start: the later of its `mtime` and its `ctime` (E19: an older copy put in its place with its old time, by `cp -p`, `rsync -a`, `tar` and `mv`, `touch -d`, a hard link or a rename, has the old `mtime`, and each of these moves the `ctime` of the file's inode; helper build 28 answers both; what does not touch the inode is a limit below), or both moments exact (CFG-004). A commit is named by Kea's own numbers (Q291, RF): the digest of `config-get`, and the daemon's `pid` and `uptime - reload` of ONE `status-get`, equal Jen's record of it (Kea's digest alone does not move with such bytes). For a record that has those numbers no clock of Jen's host is compared with a clock of the Kea host, an answer that comes late changes nothing, an answer that does not come never vouches, and the record is taken away only after two readings have named another commit. A record whose numbers the NEXT start of the same daemon could have (every record of a start, and one of a commit within 10 seconds of a start: inside a container the `pid` repeats at every restart and a start's number is 0 or 1) also names the second the daemon started, by the Kea host's own clock as its helper read it, and is believed only for a daemon that started in that second, give or take 5; a record of a start is never believed where nobody can read that clock (no SSH host). Turning investigation logging ON reloads Kea's file, so it asks the same witness first and is refused, with nothing written, at every place the daemon shows with no value and the witness does not know: a value only the running Kea may hold would be ended by that reload where the file has none, and replaced by the file's where the file has one (Q291, RE, E18; INV-016). While logging is on, a server whose daemon shows such an option with no value is therefore refused every change over the API, and so is a second turn-on that would extend the session, until Kea is restarted (the file then is the witness of the start; the session goes on, because the file holds its logger, and the refusal says so) or the session ends; every other server takes changes during a session. In every other state nobody knows, and the configuration is refused with nothing sent and a sentence that is true of both. Where a `config-write` follows, bytes the FILE has are a loss too and are named. What a put-back leaves out is asked before the change is sent and said on every road that puts a state back. The refusal names the option and the place, before anything is sent: by an API change, by a change set at its Plan and by the switch to Live API. Known limits, registered (measured: `pass/q291/k/FACTS.md`): another program's commit of the same document with such bytes is taken for Jen's when it falls in the same second of the Kea host's clock as Jen's own, or between Jen's command and the reading of the daemon's numbers that follows it, and for the daemon's start when it comes within 10 seconds of that start and brings nothing else that Kea reports (a change or a switch to Live API made in that state records the start as the witness; one writer for each daemon is what Kea supports); a commit made after the Kea host's clock was set back by exactly the time since the commit before has that commit's number, and a start after it was set back by exactly the time since the start before has that start's second; in a container, where a daemon's `pid` repeats, a restart within 5 seconds of the start before it is not told from that start, and on a server with no SSH host, or where the helper did not answer when the record was made, a restart in such a container is not told from a `config-set` of Jen's that came within 10 seconds of the daemon's start; the Kea host's clock set back to before Kea's last commit makes Kea count ages below zero, the helper cannot say when Kea started and the
server is refused until the clock has passed the commit, or, after a restart of Kea, the time of its file, which then lies ahead of the clock too (the refusal names the way out that worked on real Kea: `touch` the file, then
restart); a step forward, or back by less, moves nothing, because Kea counts its ages by the same clock and `now - uptime` stays the second it started; a hook command that changes the running configuration (`subnet4-add`, `subnet4-update`, `subnet4-delta-add`, `network4-add`, `class-add`, `class-update` and those of kea-dhcp6) or a configuration backend moves no commit, and is seen only where it moves the digest: raw bytes it puts where Kea shows no value are erased by Jen's next change; a `statistic-reset` (or `statistic-reset-all`) of the statistic that names a reload ends that record, and a server that shows an option with no value is refused until Kea restarts; where the host's own reload failed and another program's configuration, in the same moment, is the one completion Kea's log has, the helper names that one; a `chown` or `chmod` of Kea's file moves its `ctime`, so a server that shows such an option with no value is refused after one until Kea restarts (an upgrade of ISC's packages moves neither time of the file, measured from 3.0.4 to 3.0.5 and from 3.2.0 to 3.2.1, and restarts Kea after it); an older file that comes to stand there without its inode being touched - a directory moved into the place of `/etc/kea`, a file or a directory mounted over it (`mount --bind`) - has two old times and is taken for the file Kea started from (measured on 3.2.1; the directory's own `ctime` is no witness, since every `config-write` moves it): a change is refused where that file says something Kea does not run, or where Kea runs a whole entry (a subnet, an option, a class) that file does not have; where it only leaves out a single value, or differs in nothing Kea reports, bytes Kea holds and does not report are erased by Jen's next change, as in 7.4.3 (and the same after another program's `config-set` in the first seconds after Kea's start, `BOOT_COMMIT_SECONDS`), so the operator restarts Kea on that host after such an act; with a helper before build 28 an older copy that keeps its time is taken for the file Kea started from; a record with no numbers of Kea's (one 7.4.3 wrote, one of a document that holds no such option, one whose question after the set nobody answered) is compared by the clock as 7.4.3 compared it, at every use until the first reading that fits gives it Kea's numbers: another program's commit up to three seconds after Jen's set is taken for Jen's, a reading later than that takes the record away (as in 7.4.3: kept, it was refused at one press and believed at the next) unless its answer took more than a second to come, and the refusal says that Jen cannot tell a commit from a clock that differs; after a reload of the file that investigation logging did not cause (`config-reload` or SIGHUP by hand) nobody knows until Kea is restarted; Jen's own `config-reload` (the turn-on over the API) is never named, so a server that shows such an option with no value is refused while logging is on, as in 7.4.3; a reload the Kea host made is named only where the log has it alone: where the log cannot say so (a daemon that logs to stdout or syslog only, as ISC's packaged configuration does, or above INFO) a server that shows such an option with no value is refused after a session until Kea is restarted, and every other server takes changes (what the file and the daemon show is compared at every change, and a value the daemon was given in either state that it does not report is an option with no value, which is refused); a subnet command of Kea's right after the host's reload is seen in the log only at INFO; after a session that a helper before build 28 ended nothing is recorded, and a server whose daemon shows such an option with no value is refused as after any reload, with a sentence that says to update the helper; a hand edit of Kea's file within a second after a reload investigation logging caused, made before Jen has read the file, is taken for the file Kea loaded (CFG-004: a `config-write` then replaces it), and is seen only where it adds something the daemon does not show; where the Kea host RESTARTED Kea to put the logger back nothing is recorded, and the file is the witness of that start as after any restart; on a server in File over SSH or Read-only mode nothing asks before a reload (the switch to File over SSH says that a value in no file ends at the next restart or reload); a server with no SSH host whose daemon shows such an option with no value is refused after a restart of Kea until it is given an SSH host, with or without sub-options beside the option; after a `config-set` whose answer was lost Jen cannot tell its own set from another program's, so the settlement asks.
**Established.** Q288 (join j2: real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 lost an operator's raw option 43 to any change over the API and to the switch). Q289 (the pass on 7.4.1: NE, NF, NG). Q290 (the pass on 7.4.2: PN, a value 7.4.0 saved over Live API was erased by the first change after the update, because 7.4.2 believed the file Kea had written; PT, QC; `pass/q290/k/FACTS.md` is the measurement on real Kea 3.0.5, 3.2.1 and 3.3.4). Q291 (the pass on 7.4.3: RJ, the value was still erased beside a sub-option of its own; RF, one late answer or a clock three seconds off took the witness away until Kea restarted; RE, turning investigation logging on ended the value and said success; `pass/q291/k/FACTS.md` is the measurement of `status-get`).
**Enforced at.** `jen/services/dhcp_options.py` (`losses`, `definition43`), `jen/services/kea_api_config.py` (`unreported_guard`: `_api_only_guard`; `_Witness`, and `_set_until_answered`, the one sender of `config-set` and the one place a set is vouched: `_vouch_the_set`; `_commit_of`, the one definition of the numbers that name a commit; `reload_refusal`, asked by `api_daemon_differs` for the turn-on of investigation logging; `note_the_reload`), `jen/services/kea_changeset.py` (the plan), `jen/services/kea_transport_switch.py`.
**Six layers of the vouch (`kea_unreported_vouch:<server id>:<service>`; Q291 adds `pid`, `commit`, `started` and `stat`).** Live: `_Witness` asks the daemon which commit it is on and compares every number the record has
(`TestACommitIsNamedByKeasOwnNumbers::test_the_pid_is_part_of_the_name`, `TestAStartIsNamedByItsSecond::test_a_restart_from_a_file_changed_by_hand_is_another_start`,
`TestAReloadIsAskedFirst::test_a_commit_in_the_reloads_own_second_after_the_record_was_written`). Persisted: one row of `settings` for each server and daemon, with the fields 7.4.3 reads kept beside the new ones
(`TestACommitIsNamedByKeasOwnNumbers::test_the_real_record_carries_them_and_what_7_4_3_reads`). Derived: whether a change is refused, and the plan's and the turn-on's sentence
(`TestAReloadIsAskedFirst::test_the_turn_on_is_refused_where_only_the_running_kea_may_hold_a_value`). Delivered: nothing is sent about it; the refusal is the page's answer to the person who asked. Restored: a record from a
backup names a commit the daemon no longer has, is not believed, and is taken away at the first look; no record is "nobody knows" (`TestASettingsTableFromABackup`). Exported: the backup carries it with the rest of
`settings`; it holds digests, numbers and times and no option value, and the support bundle leaves it out (`TestWhereTheSettingsTableGoes`).
**Tests.**
- `tests/test_q288_j2_unreported.py::TestWhatWouldBeLost`
- `tests/test_q288_j2_unreported.py::TestTheWriters`
- `tests/test_q288_j2_unreported.py::TestTheSwitchToLiveApi`
- `tests/test_q288_j2_unreported.py::TestThePagesSayIt`
- `tests/test_q288_j2_import.py::test_CFG_017_the_options_table_says_a_value_is_not_reported`
- `tests/test_q289_o_losses.py::TestTheFileDecidesWhatTheAnswerCannotSay`
- `tests/test_q289_o_losses.py::TestADefinitionThatDoesNotMakeKeaReport`
- `tests/test_q289_o_losses.py::TestSubOptionsVouchAtTheirOwnLevelOnly`
- `tests/test_q289_o_ways.py::TestAnOptionWithNoValue`
- `tests/test_q290_o_witness.py::TestTheFileKeaWroteIsNoWitness`
- `tests/test_q291_o_witness.py::TestAReloadIsAskedFirst`
- `tests/test_q291_o_witness.py::TestAReloadIsAskedWhereTheFileHasAValueToo`
- `tests/test_q291_o_witness.py::TestAnOlderCopyKeepsItsTime`
- `tests/test_kea_helper.py::TestConfigLoadedOp::test_which_ways_of_putting_an_older_file_there_are_seen`
- `tests/test_q291_o_witness.py::TestHowLongAReadingMayTake`
- `tests/test_q291_o_witness.py::TestAReloadNobodyCanSign`
- `tests/test_q291_o_witness.py::TestAKeaHostWhoseHelperDoesNotNameItsReload`
- `tests/test_kea_helper_investigation.py::TestTheReloadIsNamedByTheOneWhoMadeIt`
- `tests/test_investigation_model.py::TestOnlyAReloadIsRecordedAsOne` (I25)
- `tests/test_q290_o_witness.py::TestJensOwnSetIsTheWitness`
- `tests/test_q290_o_witness.py::TestTheSenderVouches`
- `tests/test_q290_o_witness.py::TestWhatAPutBackLeavesOut`
- `tests/test_q290_o_witness.py::TestTheWalk`
- `tests/test_q291_o_witness.py::TestASubOptionBesideItExplainsNothing`
- `tests/test_q291_o_witness.py::TestACommitIsNamedByKeasOwnNumbers`
- `tests/test_q291_o_witness.py::TestAStartIsNamedByItsSecond`
- `tests/kea_compat/test_config_write.py::test_16_a_commit_is_named_by_the_daemons_own_numbers` (the real daemon: the number is still while nothing commits, and a set and a reload move it)
- `tests/test_q291_o_witness.py::TestAReloadIsAskedFirst`
- `tests/test_q291_u_stored_records.py::TestASettingsTableFromABackup`
- `tests/test_q291_u_stored_records.py::TestWhereTheSettingsTableGoes`

### CFG-018 - The refusal of an unreported value never locks a server
**Rule.** Putting a state back is never refused for a value Kea does not report: a rollback, and a restore of a revision Jen itself wrote unless the daemon has such a value now, are sent and the line says what is left out. An unfinished change whose settlement would leave a value out ends with the operator's named consent, whose value is a token of exactly what the card showed: the pending record, the daemon's digest, what the settlement would do and every place with its reason; any other state refuses it with nothing sent. A switch of write mode asks every refusal of its own before it settles or ends a waiting change, and whatever it did send or end is said in its line and audited whether or not the switch came about. A settlement asks the file whether its write would be refused before it sends. The switch to Live API records what the daemon started from before it lets Kea rewrite its file. The switch to File over SSH takes the file as it stands instead of writing it, and that is said with the restart it needs; where a value may exist only in the running Kea it says so, and says to save it again only where Jen can save it; a refusal that sends the operator to a restart or a reload says that it ends such a value. A Read-only server is never sent to a page for the way out. No other caller gets a consent.
**Established.** Q289 (the pass on 7.4.1: NH, NI, OS). Q290 (the pass on 7.4.2: PI, PU, QC, PV, QA, PN).
**Enforced at.** `jen/services/kea_api_config.py` (`_restart_ends`, `_put_back`, `_settlement_loss`, `replace_token`, `pending_replace`, `settlement_effect`, `file_once_settled`, `_reconcile_pending`, `_prior_way`, `unknown_in_file`, `note_the_start`, `_as_reported`), `jen/services/kea_transport_switch.py` (`_would_refuse`, `_to_api`, `_to_file`, `_after_settling`, `switch`), `jen/routes/settings/kea_transport.py` (`_audit_all`), `jen/services/kea_changeset.py` (`_say_left_out`).
**Tests.**
- `tests/test_q289_o_ways.py::TestAStateIsPutBack`
- `tests/test_q289_o_ways.py::TestAWaitingChangeCanBeEnded`
- `tests/test_q289_o_ways.py::TestToFileOverSsh`
- `tests/test_q290_o2_ways.py::TestTheBoxIsForWhatTheCardShowed`
- `tests/test_q290_o2_ways.py::TestTheAuditNamesEveryPlace`
- `tests/test_q290_o2_ways.py::TestTheSwitchChecksBeforeItSends`
- `tests/test_q290_o2_ways.py::TestAReadOnlyServerIsNotSentToTheOptionsPage`
- `tests/test_q290_o2_ways.py::TestTheSettlementAsksTheFileFirst`
- `tests/test_q290_o2_ways.py::TestFileModeSaysWhatIsInNoFile`
- `tests/test_q290_o2_ways.py::TestARestartIsNotOfferedWithoutSayingWhatItEnds`
- `tests/test_q290_o2_start.py::TestTheSwitchRecordsWhatTheDaemonStartedFrom`

### CFG-019 - An option entry is its option space and its code: nothing Jen sets, edits, removes or reads for one option touches or shows an entry of another space
**Rule.** Kea names an option by (space, code), and an entry written with no `space` is in the family's own (`dhcp4` or `dhcp6`): kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 answer it with the space written out. Everything that looks for an option in an
`option-data` list to set, change, remove or show it asks `dhcp_options.is_option` (or compares `entry_key`), so sub-option 6 of `vendor-encapsulated-options-space` is never the DNS servers beside it. A name means a code in its own space only, and an entry
with another code is another option whatever its name. A statement that reads option 6 of a reservation from a hosts database names the space. A sub-option's row on the Options page posts its space with its code (IPv4); an IPv6 one is shown and not edited there.
(Q291, E13) An entry with a `client-classes` list is for the clients of those classes only. Jen has no field for it, so `is_option` never answers it: it is kept as it is, where it is, and a set of the option changes the entry for every client or adds one. Where the
new entry stands does not matter: kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 send a client of the class the class's entry whatever stands before or after it, at each level. `only_for` is the one reader of the list, in a configuration and in a hosts database.
(Q291, E14) A page says which entry it means: every form of the Options page posts `space`. A post without it was drawn by an older release, and is refused with nothing written, a Set and a Delete alike, where the level holds an entry of that code for named classes or in another option space, be it the only one (A5-6): that page drew such an entry as the option for everyone.
**Established.** Q291 (row RT, found by the reader of lane I): until 7.4.3 the IPv4 half matched the code alone, so setting option 6 wrote over sub-option 6 of the PXE layout with success reported, and the client was sent an empty option 43. The same review measured that a set wrote over the entry of a class (E13), and that a page left open over the update posts a code with no space (E14).
**Enforced at.** `jen/services/dhcp_options.py` (`is_option`, `only_for`, `value_at`, `entry_key`, `_display`); `jen/services/kea_config_edit.py` (`_match_option_index`, `_upsert_option`, `unseen_by_an_old_page`); `jen/routes/subnets.py` (`_of_this_page`); `jen/services/kea_store/host_set.py` (`_is_dns`); `jen/services/kea_store/sql_engine.py`.
**Tests.**
- `tests/test_q291_i_option_space.py::TestSettingAndRemovingOnTheOptionsPage`
- `tests/test_q291_i_option_space.py::TestTheEditSubnetForm`
- `tests/test_q291_i_option_space.py::TestWhatThePagesRead`
- `tests/test_q291_i_option_space.py::TestAReservation`
- `tests/test_q291_i_option_space.py::TestThePage`
- `tests/test_q291_i_class_entries.py::TestSetEditAndRemove`
- `tests/test_q291_i_class_entries.py::TestAReservation`
- `tests/test_q291_i_class_entries.py::TestThePage`
- `tests/test_q291_i_class_entries.py::TestAnOldPageOfTheIpv6Half`
- `tests/test_q291_i_option_space.py::TestTheWholeTree`

### CFG-020 - A save keeps every key it was not asked to change, of every object it writes
**Rule.** Kea takes more on an object than Jen's page shows: a pool has options, classes and an id, an option entry has `always-send` and `never-send`, a class has a comment, a DDNS server has a `key-name`, a control socket has API users beside the one of Jen's form. A function that writes an object starts from the one that is there and changes
what was asked; it never makes the object again from the form. The ranges posted for a subnet are matched to the pools it has (`same_pool`, whatever the spelling): a range it has is that pool, untouched and in its place; one new range with one pool missing is that pool with another range,
where it was the form's first field or stands in its place; any other new range is a pool of its own; a pool not posted is removed. A delegated-prefix row is matched by what the page was opened with. An object that was asked to go takes its keys with it.
A field of an edit page that equals what the page was opened with is not a change and is written nowhere, so what a field cannot draw (an option stored as bytes) is never written over by its own blank; the page says that it is there (`kea_classes.also_holds`, `reservations._dns_undrawn`). A key that belongs to the value replaced goes with it: `csv-format`, a key's `secret-file`, a certificate path on a socket that becomes plain http.
(A5-2) What a page posts means what that page drew. Edit pages since 7.4.4 say so in `opened` (`own_entries`); the post of an earlier one that would write a DNS or router field over a subnet with an entry of that option for named classes, or in another option space, is refused with nothing written.
**Established.** Q291 (E16, rows A5-1 to A5-4, found by the reader of lane I). Until 7.4.3 every save of the IPv4 Edit Subnet page dropped every key of every pool but its range, since 1.0.0; `set_option4` dropped the flags of an entry (since 5.18.0) where `set_option6` kept them; a reservation in a hosts database lost an option 6 stored as bytes when its host name was edited.
**Enforced at.** `jen/services/kea_config_edit.py` (`_set_pools`, `set_pd_pools6`, `set_option4`, `_upsert_option`, `set_control_socket`, `_with_api_user`, `unseen_by_an_old_page`); `jen/services/dhcp_options.py` (`with_value`, `with_dns`); `jen/services/kea_classes.py` (`merge_class_fields`); `jen/services/kea_ddns.py`; `jen/services/kea_store/host_writes.py` (`edited`); `jen/routes/reservations.py` (`_edit_in_database`); `jen/routes/subnets.py` (`_opened_form`, `_stale_edit`).
**Tests.**
- `tests/test_q291_p_kept_keys.py::TestEveryEditKeepsEveryNote` (every function of the two editing modules, run on a configuration with a note on every object; a function added without a row fails it)
- `tests/test_q291_p_kept_keys.py::TestThePoolsOfASubnet`
- `tests/test_q291_p_kept_keys.py::TestADelegatedPrefixPool`
- `tests/test_q291_p_kept_keys.py::TestAnOptionEntry`
- `tests/test_q291_p_kept_keys.py::TestA5_4AReservationInAHostsDatabase`
- `tests/test_q291_p_kept_keys.py::TestAClassAReservationADomain`
- `tests/test_q291_p_kept_keys.py::TestTheEditSubnetPage`

### CFG-021 - What Kea spells two ways is one thing, and what is asked for as new replaces nothing
**Rule.** Kea's file keeps what somebody wrote and Kea's API answers one spelling of it. So a client-class list is read under both of its names (`client-class` and `client-classes`, `require-client-classes` and `evaluate-additional-classes`) and written under the newer one with every name it had, and the older key of that object goes, since Kea refuses an object with both; an address pool is found by its range (`same_pool`) and a subnet by its prefix (`prefix_text`), never by text.
A class saved as new, in either family, is refused when one of that name exists: nothing is replaced.
**Established.** Q291 (B2-F1, B2-F2, B2-F3). Before 7.4.4 a second class attached to an IPv4 object guarded by `client-class` took the first one's clients away (since 5.19.0), the pages did not find an IPv4 pool whose range the file spells with blanks (since 5.18.0), and a new IPv4 class replaced the one of that name (since 5.19.0).
**Enforced at.** `jen/services/kea_config_edit.py` (`_write_attachment`, `_container_for_level`, `_upsert_class`); `jen/services/dhcp_options.py` (`same_pool`); `jen/services/kea_config_view.py` (`prefix_text`).
**Tests.**
- `tests/test_q291_p_spellings.py::TestF1AttachReadsBothSpellings`
- `tests/test_q291_p_spellings.py::TestF2APoolIsItsRange`
- `tests/test_q291_p_spellings.py::TestF2ASubnetIsItsPrefix`
- `tests/test_q291_p_spellings.py::TestF3ANewClassReplacesNothing`
- `tests/test_q291_p_spellings.py::TestTheRoutes`

### CFG-022 - A certificate goes to a Kea host only with a change that restarts the daemon, and a socket's user is replaced or the save is refused
**Rule.** Kea reads its certificate when it starts. The setup of a direct https socket asks the function that makes the change (`set_control_socket`) what it will do to the configuration just read, before it issues, installs or records anything: a socket that stays as it is, its further users, headers and notes counted, gets no new certificate; a refusal is said first. Where the certificate was installed and the change was then not made, the one the host had goes back.
The posted API user is replaced where the configuration names it. Where a client's name is in a file (`user-file`, or `password-file` alone, which holds `user:password`), Jen cannot tell whose it is, and Kea lets one name in with either of two passwords: a save that would change the list of users beside such a client is refused with nothing written.
**Established.** Q291 (B2-F4, B2-F5, both found in what E16 had built for 7.4.4; no release had them).
**Enforced at.** `jen/services/kea_config_edit.py` (`set_control_socket`, `_holds_a_nameless_user`); `jen/routes/settings/infrastructure.py` (`setup_direct_socket`).
**Tests.**
- `tests/test_settings_direct_socket.py::TestB2F4NoCertificateForASocketThatStaysAsItIs`
- `tests/test_settings_direct_socket.py::TestB2F5AUserWhoseNameIsInAFile`

### CFG-023 - A form drawn from one server writes to the others only what was changed on it
**Rule.** A page shows the configuration of one server and its save goes to every server that takes changes. The page posts what each field showed (`opened`), and a field left as it was is written to no server and held to no rule: another server may hold another value there. A server that has every value already is not written and not restarted.
DDNS Naming and the class form also post each server's configuration digest as it was when the page was opened (`base_sha_<id>`), as Edit Subnet does, and a save over another configuration is refused with nothing written. A reservation in Kea's file is edited as each server holds it, never replaced with the first server's.
A post of DDNS Naming, of a class or of the IPv4 Edit Subnet page that does not say what its page showed writes every field, so it is taken only where the servers hold the same in every field of the form, read from their own configurations; else nothing is written (`OLD_PAGE`).
**Established.** Q291 (B2-F7, B2-F8; E22 for Edit Subnet, which IPv6 had since Q281).
**Enforced at.** `jen/services/opened_form.py` (`changed`, `Alike`); `jen/routes/ddns.py` (`ddns_naming_save`, `_with_the_server_named`); `jen/routes/subnets.py` (`dhcp_class_save`, `_opened_shas`, `_config_shas`, `_servers_of_an_old_page4`); `jen/services/kea_classes.py` (`merge_class_fields`); `jen/services/kea_config_edit.py` (`replace_reservation4`, `replace_reservation6`).
**Tests.**
- `tests/test_q291_p_opened.py::TestB2F7DdnsNaming`
- `tests/test_q291_p_opened.py::TestB2F8TheClassForm`
- `tests/test_q291_p_opened.py::TestB2F7TheEditSubnetPageOfAnEarlierJen`
- `tests/test_q291_p_opened.py::TestB2F8AReservationOfTheFile`
- `tests/test_q291_p_kept_keys.py::TestTheEditSubnetPage`

### CFG-024 - A key Kea renamed is one key, and one module knows both names
**Rule.** Kea's file parser takes the older name of seven keys and the daemon runs the newer one. Jen reads either name as the same key, with the value in the newer form, wherever it reads the key. A write of the key leaves the newer name alone at the key's place; an object is never left with both, which Kea refuses or, for the DDNS key, runs as the older one says. The older name of a key that is not being changed stays.
The list is Kea's own (its programs' deprecation messages and the keywords 3.3 dropped), each pair given to real Kea 3.0.5, 3.2.1 and 3.3.4 (`tests/vectors/kea_names.json`). No other file of Jen's names such a key, but for the tables and the form field listed with their reason in the test. The Kea host's helper is a file of its own and reads its two (`control-socket`, `output_options`) itself.
**Established.** Q291 (B2-F1, B2-F9, B2-F10).
**Enforced at.** `jen/services/kea_names.py` (`get`, `put`, `drop`, `renamed`); `jen/services/kea_config_edit.py` (`_write_attachment`, `_set_ddns`, `_control_sockets`, `set_logger_output`); `jen/services/kea_api_config.py` (`_walk`, `_lacks`).
**Tests.**
- `tests/test_q291_p_kea_names.py::TestB2F9TheOneFunction`
- `tests/test_q291_p_kea_names.py::TestB2F9TheListIsKeas`
- `tests/test_q291_p_kea_names.py::test_B2F9_no_other_file_names_a_renamed_key`
- `tests/test_q291_p_kea_names.py::TestB2F9EveryReader`
- `tests/test_q291_p_kea_names.py::TestB2F9EveryWriter`

### CFG-025 - A refusal of Kea's reaches the operator with a reason
**Rule.** When `-t` refuses a configuration, the answer of the helper and of the older script holds what Kea said, without the values of the configuration (LEAK-002): the lines with its word for an error, else the last five lines it wrote (at most 600 characters), else the exit code. It is never empty.
**Established.** Q291 (B2).
**Enforced at.** `jen-kea-helper` (`_run_kea_test`); `jen/services/kea_authoring.py` (`render_author_config_script`).
**Tests.**
- `tests/test_q291_p_kea_names.py::TestB2TheReasonIsNeverEmpty`

### CFG-026 - Jen never calls a configuration ready for a Kea version that does not start on it
**Rule.** Kea 3.2 (from 3.1.0) refuses a control socket with a `user` or a `password` written in it, a TSIG `secret` written in the configuration and an `http` socket with neither TLS nor
`authentication`: the key's presence counts, not its value. Jen's own forms write the first three and Kea 3.0 runs them, so what Jen says before an upgrade is judged by the later version. Readiness is
"ready" only when every daemon Jen knows of was READ and is clean: `summarize` is never ready without an ok of the credential check, a daemon that was not read is "Not checked" (warn), a finding in either
witness (the running daemon's `config-get`, or Kea's file) fails, and no sentence carries a value. The file is read over SSH only on an admin's Refresh; a render opens no SSH. Kea's own refusal is shown with
the way out, added where Jen reads Kea's test answer and not in a route. (C2-G5) `ok` names the daemons that were read; a kea-dhcp-ddns Jen was never told about is said to be not looked at or to have no
file there, never to be clean. (C2-G6) "Remove the direct socket and set it up again" is said of a server only where the form can put the socket back: `kea_credentials.socket_again` is the one place. No example of the guides is one Kea 3.2 refuses.
**Established.** Q291 (lane S). Until 7.4.4 the guide's own plan led a Kea 3.0 site into an upgrade after which no daemon started.
**Enforced at.** `jen/services/kea_readiness.py` (`scan_refused_credentials`, `summarize`, `with_way_out`), `jen/services/kea_credentials.py` (`look`), `jen/services/health.py` (`_kea32_clear_credentials`),
`jen/services/kea_host.py` (`_from_helper_test`, `_parse_legacy_script_out`), `jen/services/kea_api_config.py` (`test`).
**Tests.**
- `tests/test_q291_s_clear_credentials.py::TestTheReadingAgainstRealAnswers` (what the three daemons of Kea 3.0.5, 3.2.1 and 3.3.4 answered)
- `tests/test_q291_s_clear_credentials.py::TestTheHealthRow`
- `tests/test_q291_s_clear_credentials.py::TestTheFileOverSsh`
- `tests/test_q291_s_clear_credentials.py::TestC2G5AKeaDhcpDdnsNobodyRead`
- `tests/test_q291_s_clear_credentials.py::TestC2G6TheSocketThatCannotBePutBack`
- `tests/test_q291_s_clear_credentials.py::TestTheWayOutReachesEveryRoute`
- `tests/test_q291_s_clear_credentials.py::TestTheGuide`
- `tests/test_kea_readiness.py::TestScanRemovedKeys::test_minor_of_and_summarize`
- `tests/kea_compat/test_q291_clear_credentials.py::test_what_jens_form_writes_is_judged_as_kea_judges_it`

### CFG-027 - Kea's configuration is read byte for byte
**Rule.** A string of Kea's configuration is bytes: Kea keeps a raw byte as it is, reads `\u00XX` as ONE byte, refuses `\u0100` and up, and `config-get` answers each byte of 0x80 and above as
`\u00XX`. Every place that turns the bytes of a Kea configuration file into a document goes through one function, `_kea_document` in the helper and `kea_text` in Jen (for a host without the helper), one
character for each byte, so a save of one thing changes no byte of another. A name the configuration gives (the log file, the unix socket, a credential file) is turned back into its bytes by `_kea_path`
where the helper opens it. On a host whose helper is before build 28 a File save is refused before anything is written where it would write a character from U+0080 to U+00FF back into a file that, as that helper reads it, holds one: the two
spellings cannot be told apart from there, so a file that spells every such byte `\u00XX` is refused too. Turning investigation logging ON is refused the same way, before the file is written or the
host armed. A Jen rollback and the writes that take logging off are not refused. Such a sentence names the place, never the value.
What this rule does not cover: a helper before build 28 that ends a session by itself writes a letter typed during the session back wrong; a credential FILE's content is still read as UTF-8, and a revision an earlier Jen took of such a file holds what that Jen read (its page says so).
**Six layers.** Live: the daemon's own answer spells the bytes the same way and was always exact. Persisted: a save writes `\u00XX` for the byte Kea holds. Derived: a digest of the file is of its bytes, as before.
Delivered: a client is given the option's same bytes. Restored: the helper's restore of investigation logging, a Jen rollback and a revision taken by this release. Exported: a revision's text is the document that was read.
**Established.** Q291 (lane P, round 5). Until 7.4.4 a raw e-acute in the file (two bytes) came back as one after a save of anything; in the lease database's password Kea then did not start.
**Enforced at.** `jen-kea-helper` (`_kea_document`, `_kea_path`), `jen/services/kea_authoring.py` (`kea_text`), `jen/services/kea_host.py` (`_text_an_older_helper_changes`), `jen/services/kea_readiness.py`
(`with_way_out`, `place_of_a_character`), `jen/routes/servers.py` (`config_history_detail`, `config_history_restore`).
**Tests.**
- `tests/test_q291_p_text_bytes.py::TestTheRecordedBytes` (what Kea 3.0.5, 3.2.1 and 3.3.4 held before and after a save)
- `tests/test_investigation_model.py::TestLoggingIsNotTurnedOnOverATextAnOlderHelperMisreads` (I27)
- `tests/test_q291_p_text_bytes.py::TestOneReader`
- `tests/test_q291_p_text_bytes.py::TestANameOfAFile`
- `tests/test_q291_p_text_bytes.py::TestAnOlderHelper`
- `tests/test_q291_p_text_bytes.py::TestTheSentences`

### INSTALL-001 - Neither the installer nor the root updater removes a package to install one
**Rule.** `install.sh` asks for a database client only when the box has neither `mysql` nor `mariadb`, by a name Ubuntu 22.04, 24.04 and 26.04 all have. Every `apt-get install` that Jen's own box runs as root carries `--no-remove` (the installer's dependency step, the updater's virtualenv step and its retry, a plugin's OS packages), so apt fails instead of removing a package to make room. The one reviewed exception is the local MariaDB install, which INSTALL-002 guards. What a Kea host's install removes is HOST-004.
**Established.** Q289 (the pass on 7.4.1: OM, a fresh install on Ubuntu 22.04 stopped at a package 22.04 does not have). Q290 (QM, the root updater's two installs; the update that brings 7.4.3 is still run by the updater already installed).
**Enforced at.** `install.sh` `install_dependencies`; `jen-update-root.py` `_build_venv_with_apt_recovery`, `_apt_install_packages`; the CI job `installer-packages`.
**Tests.**
- `tests/test_q289_u_install.py::TestWhatTheInstallerAsksApt`
- `tests/test_q289_u_install.py::TestTheCiAsksApt`
- `tests/test_q290_x_apt.py::test_qm_every_argument_list_that_installs_with_apt_refuses_to_remove`
- `tests/test_q290_x_apt.py::test_qm_no_shell_string_in_jens_python_installs_with_apt_unreviewed`
- `tests/test_q290_x_apt.py::test_qm_every_apt_install_in_the_shell_refuses_to_remove_or_is_the_reviewed_one`
- `tests/test_q290_x_apt.py::test_qm_the_venv_install_carries_no_remove_on_the_retry_too`
- `tests/test_q290_x_apt.py::test_qm_a_plugins_packages_carry_no_remove_and_apts_refusal_is_the_reason`

### INSTALL-002 - The installer never removes a database server
**Rule.** Before `install.sh` offers or runs a local MariaDB install it asks apt what that would remove; it goes on only when every removed package is on the reviewed list of MySQL client packages, a dry run it cannot read refuses, and apt is run with a `DPkg::Pre-Install-Pkgs` hook that stops it before dpkg on any other removal. A MySQL that apt did not install is outside what apt can answer. "Installed" is dpkg's own status (`install ok installed`), never the exit code of `dpkg -s`: a server package that was removed and not purged is not installed, so apt is asked there too. A server here whose root refuses the socket login is said at once, and what the installer created is not created a second time.
**Established.** Q290 (the pass on 7.4.2: PK, a `y` removed a running MySQL server and a Kea stopped serving). Q291 (the pass on 7.4.3: RX, a MariaDB that was removed and not purged was called already installed; and, found while fixing it, an unattended install that created the database without end on a server that already had a user of Jen's name with another password).
**Enforced at.** `install.sh` `_jen_db_local_install_allowed`, `_jen_db_install_local`, `_jen_db_write_apt_guard`; the CI job `installer-keeps-a-database-server`; `install.sh` `_pkg_installed`, `_jen_db_mariadb_installed`, `_jen_db_root_refused`, `_jen_db_created_here`.
**Tests.**
- `tests/test_q290_u_installer.py::TestWhatAptSaysItWouldRemove`
- `tests/test_q290_u_installer.py::TestTheQuestionIsNotAskedWhereAServerWouldGo`
- `tests/test_q290_u_installer.py::TestNothingAdvisesTheOptInThere`
- `tests/test_q290_u_installer.py::TestTheInstallItself`
- `tests/test_q290_u_installer.py::TestTheGuardAptRuns`
- `tests/test_q290_u_installer.py::TestTheCiAsksEachReleasesApt`
- `tests/test_q291_u_installer.py::TestOneDefinitionOfInstalled`
- `tests/test_q291_u_installer.py::TestIsAMariaDbServerHere`
- `tests/test_q291_u_installer.py::TestAptIsAskedInThatState`
- `tests/test_q291_u_installer.py::TestWhereTheLocalInstallCannotWork`
- `tests/test_q291_u_installer.py::TestTheGuardDirectoryIsRemoved`
- `tests/test_q291_u_installer.py::TestTheWholeTree`

### INSTALL-003 - A database client is named in one place, and no client is never "unreachable"
**Rule.** Shipped scripts call `mysql` or `mariadb` only through `_db_client`; with neither on the box the installer says the client is missing and never that the database did not answer
**Established.** Q290 (the pass on 7.4.2: QH, MariaDB.org's packages without their recommends have no `mysql` command, and a working database was called unreachable).
**Enforced at.** `install.sh` `_db_client`, `_db_no_client_text`, `test_mysql`.
**Tests.**
- `tests/test_q290_u_client.py::TestNoShippedScriptNamesAClient`
- `tests/test_q290_u_client.py::TestTheClientThatIsThereIsUsed`
- `tests/test_q290_u_client.py::TestWithNoClientNothingSaysUnreachable`

### FILE-001 - A secret is private from its first byte; a privileged write never resolves a service-owned parent by pathname
**Rule.** No secret is written by a plain `open`, redirect or `cp`; a `.prev` is made only by the certificate set's commit; root never copies anything into the app tree from the config or content directories.
**Established.** Q150, Q151, Q155.
**Enforced at.** `jen/services/private_files.py`, `tools/private_write.py`.
**Tests.**
- `tests/test_invariant_sweeps.py::TestS1SecretsArePrivateFromTheirFirstByte`
- `tests/test_invariant_sweeps.py::TestS2NoLiveFileIsMovedAwayBeforeItsReplacementExists`
- `tests/test_invariant_sweeps.py::TestS9TheRootInstallerTrustsOnlyTheTarballAndItsOwnSnapshots` (Q171: the updater opens no path for writing that is not reviewed; the layout-check cache is written by `mkstemp` + `os.replace`)
- `tests/test_jen_update_root.py::TestLayoutCheckCacheIsWrittenByReplacement`
- `tests/test_q171_access.py::TestDdnsLogPathStaysInsideVarLog` (the legacy `sudo tail` is handed only a `*.log` under /var/log)
- `tests/test_private_write_tool.py::TestItRefusesToFollowOrReplaceALink`

### MIG-001 - Every DDL statement has its own guard, and an interrupted migration re-runs to the final schema
**Rule.** A schema change is a new numbered migration; every DDL statement in it has its own guard so a migration interrupted between statements finishes when it runs again.
**Established.** Q150, Q151. Q226 (migration 39, `login_lockouts`: one `CREATE TABLE IF NOT EXISTS`). Q227 (AM8: sweep S3's statement pattern did not match `CREATE TABLE`, so migration 39's guard was held by its own test alone; the pattern matches it).
**Enforced at.** `jen/models/migrations.py`.
**Tests.**
- `tests/test_invariant_sweeps.py::TestS3EveryMigrationStatementHasItsOwnGuard`
- `tests/test_migrations.py::TestMigration33ClientProblemsScopeKey::test_an_interrupted_migration_finishes_the_key_it_never_reached`
- `tests/test_migration_6_interrupted.py`
- `tests/test_migrations.py::TestMigration39LoginLockouts`
- `tests/test_a_page_carries_only_what_it_names.py::TestCreateTableIsDdl`

### TXN-001 - A multi-server change validates every target before the first write and compensates or stays visibly unresolved
**Rule.** One config edit pushed to several Kea servers is planned and preflighted on every target before the first write, committed sequentially, and reverted on the committed targets if a
later one fails; a revert that cannot finish is a persistent, named rollback failure.
**Established.** Q24, Q150, Q151. Q223 to Q228 (the ROLLBACK FAILED line names each target by what its revert REPORTED: still on the new config, half done over the API, or not known because the revert raised before it reported anything - CFG-002 holds the api half's rules and its tests; Q228, AN21 and AN25, brought the file half and this entry up to them).
**Enforced at.** `jen/services/kea_changeset.py::apply_change`.
**Tests.**
- `tests/test_kea_changeset.py::TestApplyChangeRevert`
- `tests/test_kea_changeset.py::TestFailedRestartRollsBack`
- `tests/test_kea_changeset.py::TestTwoServersWithOneNameAreTwoTargets`
- `tests/test_author_config_changeset.py::TestAnAuthoredChangeIsAllOrNothing`
- `tests/test_a_secret_stays_with_its_destination.py::TestAFileRestoreThatRaisedIsNotKnown`

### TXN-002 - A commit that raised is an outcome nobody knows, never a rollback
**Rule.** A handler that says "rolled back" or "nothing was changed" does not run for a failure of the commit itself. The server may have applied a commit whose reply was lost, and a
rollback sent afterward returns without an error either way. Every commit of an import or a migration that raises is `dbexport.ImportOutcomeUnknown`: no rollback is sent, none is claimed, and the page, the
log and the audit row say the outcome is not known. A failure before the commit whose rollback returned is `dbexport.ImportRolledBack`, and only that one is recorded as rolled back.
For a failure BEFORE its commit, `dbexport.migrate_kea` compensates by primary key on a fresh connection when its rollback is not confirmed, and says the target was rolled back only when that delete ran (Q244, BB30): when
neither is confirmed it says so (`KEA_MIGRATION_NOT_UNDONE`). And a plugin commit that was not confirmed ends neither the restore of the plugins after it nor the audit row's truth (Q244,
BB3, BB4): they get a connection of their own, and the row is `DB_IMPORT_FAILED`.
The rule as source (Q252): a `commit()` that ends a transaction is never in the body of a `try` one of whose handlers sends a rollback on the same connection or says "rolled back" or
"was touched"; the commit is sent after that `try`, in one of its own. `migrate_kea` and `migrate_jen` had theirs inside it: a reply lost on a connection that stayed up was "the target
was rolled back" with the rows there, and `migrate_jen` said "the tables it created on the target were removed" after a drop that ran under `suppress`. A lost commit of `migrate_kea` now
sends no rollback and no delete. `migrate_jen` drops the tables it created (they are its own, in a database that had none of them) on a connection of its own and says "removed" only when
that ran, before the commit or after it. Every migration that fails leaves a `DB_MIGRATE_FAILED` row. And one status says what an import's result lines mean
(`dbexport.import_status`): the row is `DB_IMPORT` only when no part failed. A put-back is an import too: `dbexport._roll_back_to` and the restore tool's `rollback_snapshot` ask the
same status of the lines their lenient import returns, and a put-back with a part that failed is a put-back that failed (the snapshot is kept), never "put back exactly as it was".
**Established.** Q242 (finding 2 of the independent review of v7.1.0-beta.10). Q238 (AW9: a rollback that itself failed). Q244 (BB3, BB4, BB30). Q252 (findings R1 and R3 of the
independent review of v7.2.0-beta.9).
**Enforced at.** `jen/services/dbexport.py::import_kea`, `::import_jen`, `::migrate_kea`, `::migrate_jen`, `::import_status`; `::_roll_back_to`; `jen/routes/database.py::import_confirm`, `::migrate_run`; `jen/tools/restore.py::rollback_snapshot`.
**Tests.**
- `tests/test_a_commit_that_raised_is_not_a_rollback.py::TestTheKeaImport`
- `tests/test_a_commit_that_raised_is_not_a_rollback.py::TestTheJenImport`
- `tests/test_a_commit_that_raised_is_not_a_rollback.py::TestThePageAndTheAuditRowSayWhichOfTheThreeItWas`
- `tests/test_a_lost_plugin_commit_does_not_stop_the_plugins_after_it.py::TestTheFunction`
- `tests/test_a_lost_plugin_commit_does_not_stop_the_plugins_after_it.py::TestTheRouteAndItsAuditRow`
- `tests/test_migrate_contract.py::TestAMigrationThatCouldNotBeUndoneDoesNotSayItWas`
- `tests/test_q252_a.py::TestACommitIsNeverInsideTheTryThatUndoesIt`
- `tests/test_q252_a.py::TestAKeaMigrationWhoseCommitWasLost`
- `tests/test_q252_a.py::TestAJenMigrationWhoseCommitWasLost`
- `tests/test_q252_a.py::TestAMigrationThatFailedLeavesARowAndItsOwnSentence`
- `tests/test_q252_a.py::TestWhoeverRecordsAnImportThatWorkedAsksFirst`
- `tests/test_q252_a.py::TestTheAuditRowOfAnImportSaysWhatThePageSays`
- `tests/test_q252_a.py::TestAPutBackThatFailedInPartIsNotCalledExact`
- `tests/test_q252_a.py::TestTheRestoreToolsPutBack`
- `tests/test_q252_a.py::TestEveryCallOfTheImportIsAnswered`

### TXN-003 - A row that hangs on a replaced table stays only with the record it was on
**Rule.** A restore in replace mode that replaces a parent table (`dbexport.JEN_DEPENDENTS`: today `users`) leaves no row of a dependent table on a parent row that is not the record
it was on. A dependent the file carries is restored from it; a selection that leaves out a dependent the file carries is refused before anything is touched (`_missing_dependents`, Q128).
For a dependent the file does NOT carry, the import does, in its own transaction, what that table's own foreign key says, and only for the rows whose parent row is gone or whose key now
holds a different name (`JEN_PARENT_IDENTITY`: an account is its id and its username): `CASCADE` removes the row, `SET NULL` keeps it and clears the column (an API key outlives its
creator, migration 23). The rows of a parent that is the same before and after are kept, and a line names each table that changed and the number of rows. Foreign key checks are off
during an import, so the database never does this itself. The rule acts for a parent that was in fact replaced, never for one the restore was asked for and left unchanged, and merge
mode replaces nothing and changes nothing. Two earlier forms were wrong in opposite ways: v7.2.0-beta.1 left every such row on its id whoever held it afterward (BD1), and
v7.2.0-beta.2 emptied every such table whole, which deleted the API keys, MFA methods and passkeys of accounts that had not changed (BE1, BE2).
**Established.** Q245 (BE1, BE2, BE3 of the pass on v7.2.0-beta.2). Q244 (BD1 of the pass on v7.2.0-beta.1). Q128 (the refused selection).
**Enforced at.** `jen/services/dbexport.py::import_jen`, `::_settle_dependents_the_file_lacks`, `::_missing_dependents`.
**Tests.**
- `tests/test_a_replaced_parent_keeps_no_row_the_file_lacks.py::TestTheSameAccountsKeepEverything`
- `tests/test_a_replaced_parent_keeps_no_row_the_file_lacks.py::TestAnAccountTheFileDoesNotBring`
- `tests/test_a_replaced_parent_keeps_no_row_the_file_lacks.py::TestAnIdThatNowHoldsADifferentName`
- `tests/test_a_replaced_parent_keeps_no_row_the_file_lacks.py::TestWhatIsLeftAlone`
- `tests/test_a_replaced_parent_keeps_no_row_the_file_lacks.py::TestTheSchemaSaysWhatHappensToARow`
- `tests/test_a_replaced_parent_keeps_no_row_the_file_lacks.py::TestTheHelper`
- `tests/test_a_commit_that_raised_is_not_a_rollback.py::TestNoHandlerOfACommitClaimsARollback`
- `tests/test_plugin_restore_lifecycle.py::TestStrictAboutAPluginWhoseCodeIsPresent::test_a_plugins_commit_that_raised_is_not_called_a_rollback`
- `tests/test_kea_binary_decode.py::TestARollbackThatFailsIsNotARollback`

### TXN-004 - A restart of a Kea daemon is paced under systemd's start limit, and a change to a pair waits for each server to be steady
**Rule.** The one place Jen sends a restart of a Kea daemon (`kea_host.service_action`, called for every restart of the change set through `kea_changeset._restart`) keeps the times of the restarts it sent
to each daemon of each server and never sends a fifth inside eleven seconds: it waits for the oldest to leave the window and then sends, and says how long it waited. It never refuses, because the
caller may be a rollback that must restart. systemd refuses a sixth start in ten seconds and leaves the unit `failed`, with no DHCP, until a person starts it. A restart that failed counts, a status or
an enable does not, and a start Jen did not send is not seen. Between one target's commit and the next target's, a change set on a server that reports an HA state waits for that server's `ha-heartbeat`
to report a state it rests in (`hot-standby`, `load-balancing`, `partner-down`, and from Q270 `passive-backup` and `backup`), for at most 15 seconds, and continues with one warning on a timeout: a `config-set` or a restart puts a server in WAITING for
about two seconds and two at once left a pair with no DHCP (`docs/ARCHITECTURE.md` sections 3.3 and 3.20).
**Established.** Q269 (BR1 of the pass on v7.3.0-beta.4; plan R36).
**Enforced at.** `jen/services/kea_host.py` (`service_action`, `_wait_for_a_start`); `jen/services/kea_changeset.py` (`_restart`, `_wait_for_ha`).
**Tests.**
- `tests/test_q269_a.py::TestARestartIsPaced`
- `tests/test_q269_h.py::TestTheChangeWaitsForTheServer`
- `tests/test_q270_t.py::TestAChangeSetsRestartGoesThroughThePacing`
- `tests/test_q270_s.py::TestTheNextRestartWaits`
- `tests/test_q270_s.py::TestAProcessThatJustStarted`
- `tests/test_q270_s.py::TestTheWaitedSentence`
- `tests/test_q270_s.py::TestPassiveBackupRests`

### TXN-005 - A restart is a success only when the unit stayed active
**Rule.** `systemctl restart` exits 0 when the unit was started, and a configuration that `kea-dhcp4 -t` accepts can be one the daemon refuses a moment later; systemd then restarts the unit until its start
limit and leaves it `failed`. So `kea_host.service_action` asks the same server's `status` (the helper's `service` op) at 1, 2 and 3 seconds after a restart that answered
`ok` (`RESTART_HOLD_CHECKS`), and the restart is `ok` only when every check says `active`: a state that is not `active` makes the answer a failure with `not_held` set, which the change set treats as any
failed restart (every target is put back and restarted). A check that could not be asked, was refused, or was answered by the legacy path leaves the restart `ok` with `hold_unknown` and one warning, never a
failure; a restart the legacy path sent is not checked at all, since the documented legacy grant has no status command and a refusal read as "not
active" would roll back every good change on such a host. A restart that did not hold fills that
server's and daemon's pacing record, so the rollback's restart waits a whole window; an empty record is read as `RESTART_BURST` starts made when the process began, so a restarted Jen does not send a sixth
start. No helper op was added: the check is the existing `status` (`docs/ARCHITECTURE.md` section 3.3).
**Established.** Q270 (BS1, BS17, BS18 of the pass on v7.3.0-beta.5).
**Enforced at.** `jen/services/kea_host.py` (`service_action`, `_hold_the_restart`, `_wait_for_a_start`, `waited_sentence`); `jen/services/kea_changeset.py` (`_restart`).
**Tests.**
- `tests/test_q270_s.py::TestARestartIsHeld`
- `tests/test_q270_s.py::TestTheNextRestartWaits`
- `tests/test_q270_s.py::TestAChangeSetThatDidNotHold`
- `tests/test_q270_s.py::TestAProcessThatJustStarted`

### TXN-006 - A failed statement is never run again by the pool
**Rule.** A statement that fails inside a `with jen_db()` / `kea_db()` / `kea6_db()` block is raised to the caller; DBUtils never runs it again on the same or a new connection, which
would commit it without the statements before it. A connection that died while idle is replaced by the pool's ping at checkout.
**Established.** Q288 (row E4: found with the 11.8 reproduction; present since the pool was introduced).
**Enforced at.** `jen/models/db.py` (`_never_run_a_statement_again`, `isfatal` of every `PooledDB`).
**Tests.**
- `tests/test_q288_u_sessions.py::TestAStatementIsNeverRunAgain`
- `tests/test_db_session.py`

### TXN-007 - Every session of Jen reads and writes as on MariaDB before 11.6
**Rule.** Every connection the program opens runs `SESSION_INIT`: UTC, and `innodb_snapshot_isolation` off where the server has it by default (MariaDB 11.6.2 and later), so a row
another connection changed since the block's first read is written, not refused with 1020.
**Established.** Q288 (row E4).
**Enforced at.** `jen/models/db.py` (`SESSION_INIT`), `jen/services/dbexport.py`.
**Tests.**
- `tests/test_q288_u_sessions.py::TestEveryConnectionJenOpens`
- `tests/test_q288_u_sessions.py::TestASecondWriterBetweenReadAndWrite`
- `tests/test_db_session.py`

### BG-001 - Health reports what is proven, never what was once attempted
**Rule.** A background worker's health is its liveness, the age of its last dispatch and its job outcomes - never the fact that it was once started or once attempted.
**Established.** Q154, Q155, Q156, Q157.
**Enforced at.** `jen/services/health.py` and the scheduler's job bookkeeping.
**Tests.**
- `tests/test_health_liveness.py::TestBackgroundWorkersProveLiveness`
- `tests/test_health_liveness.py::TestTheSchedulerReportsItself`

## Failing closed and how rules are enforced

### FAIL-001 - A failed read on a security or safety path is distinguished from an empty result
**Rule.** In the modules that make security or safety decisions, an `except` that returns an empty value (`None`, `{}`, `[]`, `""`, `False`) or passes is on a reviewed list with the reason it
fails CLOSED there (a refusal, not a permission). A failed settings read answers "unknown", never "nothing outstanding".
**Established.** Q159, Q164, Q166. Q224 (AJ11: sweep S10 sees a tuple return whose first element is empty; `is_locked_out` and `is_mfa_locked_out` fail CLOSED - a lockout that cannot be measured is a lockout for a minute). Q225 (AK21: a stored `users.subnet_access` that is not a JSON list is NO subnets, never every subnet). Q226 (AL20: a list with an element that is not an id is no subnets either).
**Enforced at.** The sweep S10 over the listed modules; `settings_ever_loaded` in `jen/models/user.py`; `User.__init__` in `jen/models/user.py` (the one reader of a stored scope); the Security page's permanent-lockout count and the landing page's channel count (Q228, AN4: a count that could not be read is printed as could not be read, never as 0 - the page said no lockout was in force while `is_locked_out` failed closed)
**Tests.**
- `tests/test_invariant_sweeps.py::TestS10FailedReadsOnSecurityPathsAreNotEmptyResults`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestTheLockoutChecksFailClosed`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestAnUnreadableScopeIsNoSubnets`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestAScopeListWithABadElementIsNoSubnets`
- `tests/test_a_secret_stays_with_its_destination.py::TestACountThatCannotBeReadSaysSo`

### BOUND-001 - A stored number is bounded where it is written AND where it is read, and a reader puts a row the form never wrote where the policy is strictest
**Rule.** A settings number that reaches a statement (`INTERVAL %s DAY`, `INTERVAL %s MINUTE`) or a policy decision is bounded on the form (a thousand attempts, a week of lockout
minutes, ten years of retention days) and is a `%s` parameter, never text in the statement; and the READER applies the same bound and the same whole-number test, because a value
stored by an earlier release, or by hand, is past the form. A row the form never wrote reads as the STRICTEST policy, never as none: a rate-limit mode outside its four words is `both`,
a count or a duration that is not whole is its default, one past the bound is the bound, and a retention past the bound prunes at the bound (it used to make the DELETE fail on every
pass and the table was never pruned).
**Established.** Q224 (AJ18: the three bounds and the parameterized window). Q225 (AK3, AK13, AK19: the readers). Q226 (AL5, AL8, AL9, AL11: ONE table, `jen/services/setting_bounds.py`, and ONE reader, `bounded_setting`; every form asks `in_bounds` of the same table; a page prints what the server applies; a retention of 0 on a history key is 1, never a table emptied). Q227 (AM10: the Alerts and Reports pages were on the raw-reader test's allowlist and printed a stored 0 or 5000 the server never applies; AM27: `_int_setting`'s second argument is not read, so each caller's number is held equal to the table's).
**Enforced at.** `jen/services/setting_bounds.py`: `SETTING_BOUNDS` (the table), `bounded_setting` (the one reader - `auth.get_rate_limit_settings`, `alerts.purge_history`'s `days()`, `alerts._int_setting`, `alerts.alert_log_retention_days`, `user.get_stale_device_days`, Health's three reads and the Subnets page's threshold all read through it) and `in_bounds` (the forms' test: the Security, System, Alerts, Reports and Devices forms); the Security and System pages PRINT what the reader applies, never the stored text. Held by `TestOneTableOfBounds::test_no_reader_under_jen_reads_a_bounded_key_raw`, a whole-`jen/` source test. The System page's `MAX_AUDIT_RETENTION_DAYS` is `alerts.MAX_RETENTION_DAYS`, which is the table's bound. (Q227) The Alerts and Reports pages print through `bounded_setting` too, so the raw-reader test's allowlist is `setting_bounds.py` alone, and each caller of `alerts._int_setting` carries the table's default.
**Tests.**
- `tests/test_the_mode_is_part_of_the_strictness.py::TestARateLimitThatCannotBeReadIsTheStrictest`
- `tests/test_the_mode_is_part_of_the_strictness.py::TestARetentionPastTheBoundIsTheBound`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestTheSecurityRatchetAndTheBounds`
- `tests/test_a_scoped_admin_reads_no_log.py::TestTheSecurityPageBoundsItsNumbers`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestOneTableOfBounds`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestAZeroRetentionNeverEmptiesATable`
- `tests/test_the_alerts_page_keeps_its_secrets.py::TestTheSecurityPagePrintsWhatTheServerApplies`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheCallersNumbersAreTheTables`


### BOUND-002 - A list page decides a per-row control in one bounded read, and a read that fails draws the control
**Rule.** A page that lists clients never makes a lookup per row before it draws. The Problems page decides Investigate for at most `INVESTIGATE_ROWS` rows in ONE worker with a budget of time
(`INVESTIGATE_BUDGET_S`) behind a semaphore of one, so that a Kea or a database that does not answer costs the page its budget once, not once per row; the first lookup that fails or cannot read a
store ends the judging, and every row that was not judged gets the button (a button that leads to "no client matched" is the smaller fault than a missing one or a page that does not come).
**Established.** Q285 (the pass on Q284, HD: Q284 resolved every listed client, up to 500, before the page drew; with a Kea that did not answer each row waited out its own timeout).
**Enforced at.** `jen/routes/problems.py` (`_investigate_answers`, `_row_links`).
**Tests.**
- `tests/test_q285_problems.py::TestTheInvestigateButtonIsDecidedInABoundedRead`

### IMPORT6-001 - An import of one family is never read by the steps of the other
**Rule.** The import wizard keeps one plan per session. A plan made from a `dhcpd6.conf` or a Windows DHCPv6 export is invisible to the IPv4 preview, apply and retry steps, and an IPv4 plan to the IPv6
ones: the family comes from the URL's source, never from a form field, and a step that finds a plan of another family finds no plan.
**Established.** Q285 (the IPv6 importers share the IPv4 wizard's preview, apply and retry functions).
**Enforced at.** `jen/routes/subnets.py` (`_get_import_plan`, `_import_family`).
**Tests.**
- `tests/test_dhcp6_import_wizard.py::TestOneFamilyNeverReadsTheOthersPlan`

### IMPORT6-002 - The IPv6 import does not exist with IPv6 off
**Rule.** With `ipv6_enabled` off the Subnets page has no IPv6 import button, every IPv6 import URL answers 404 and nothing is stored. Every step of it is a superadmin's.
**Established.** Q285.
**Enforced at.** `jen/routes/subnets.py` (`_require_ipv6()` in `import_isc6`, `import_windows6`, `import6_review` and `_import_family`).
**Tests.**
- `tests/test_dhcp6_import_wizard.py::TestWithIPv6Off`
- `tests/test_dhcp6_import_wizard.py::TestWhoMayImport`

### IMPORT6-003 - An importer carries a statement or names it; it never drops one silently and never guesses
**Rule.** Every `option` statement of a `dhcpd6.conf` is carried into the plan or named in a note with its line. A class is imported only for a match Jen reads (the client's DUID, whole or its
leading bytes); any other match is a note, and a pool that names such a class is imported unguarded WITH a note, never with a guessed test.
**Established.** Q285.
**Enforced at.** `jen/services/isc_dhcp6_import.py` (`_Interp6`, `option_statement6`, `_comparison_to_rule6`); `jen/services/dhcp6_import.py` (`options_to_kea6`).
**Tests.**
- `tests/test_dhcp6_import.py::TestDhcpd6Options`
- `tests/test_dhcp6_import.py::TestDhcpd6Classes`

### IMPORT6-004 - The Windows DHCPv6 import says it is unchecked wherever its result is shown
**Rule.** The Windows DHCPv6 importer was built from the published format of `Export-DhcpServer` and has not been checked against an export of a real server with IPv6 scopes. Until it has, the sentence
that says so (`UNCHECKED`) is the first note of every plan it makes and is printed on its upload page.
**Established.** Q285 (the maintainer's decision of 2026-12-25: build from the schema, and say so).
**Enforced at.** `jen/services/win_dhcp6_import.py` (`UNCHECKED`, `parse_export6`); `templates/import_windows6.html`.
**Tests.**
- `tests/test_dhcp6_import.py::TestWindowsExport`
- `tests/test_dhcp6_import_wizard.py::TestWindowsExport`

### IMPORT6-005 - A dhcpd scope's settings apply wherever they stand in it
**Rule.** A scope's own statements are read before its blocks, in both families, as dhcpd does, which has no order between them.
**Established.** Q286 (JI of the pass on Q285: options lost and lifetimes wrong with a false line).
**Enforced at.** `jen/services/isc_dhcp_import.py`, `jen/services/isc_dhcp6_import.py` (the walk).
**Tests.**
- `tests/test_q286_importers.py::TestJI`

### IMPORT6-006 - A dhcpd quoted string is its bytes
**Rule.** Escapes in quoted strings are decoded the way dhcpd's own reader decodes them, DUIDs and class matches use the bytes, and a text option that is not text after decoding is written as hexadecimal with a note.
**Established.** Q286 (JS: a quoted DUID was imported as another DUID, silently).
**Enforced at.** `jen/services/isc_dhcp_import.py` (the tokenizer), `jen/services/isc_dhcp6_import.py`.
**Tests.**
- `tests/test_q286_importers.py::TestJS`

### IMPORT6-007 - Two names of a file never become one Kea name
**Rule.** Class and shared-network names that would collide after Kea's limits are made unique, and the preview says which was renamed.
**Established.** Q286 (JY: the last test won and a pool admitted another group).
**Enforced at.** `jen/services/isc_dhcp_import.py`, `jen/services/isc_dhcp6_import.py`, `jen/services/win_dhcp_import.py`.
**Tests.**
- `tests/test_q286_importers.py::TestJY`

### IMPORT6-008 - A parser of an imported file never raises on the depth of its nesting
**Rule.** A file nested deeper than the limit, in blocks or parentheses, is refused with a sentence.
**Established.** Q286 (JZ: a `RecursionError` was a 500).
**Enforced at.** `jen/services/isc_dhcp_import.py`, `jen/services/isc_dhcp6_import.py`.
**Tests.**
- `tests/test_q286_importers.py::TestJZ`

### IMPORT-001 - An import is written to every server that takes changes, or to none, and to the servers its preview confirmed
**Rule.** Apply writes every server whose write mode is not Read-only, in one change set with the file reservations; where the servers would not take the same import nothing is written and the sentence says what differs, with each server's value, and both ways out (`IMPORT_WAYS_OUT`: make what is named the same and preview again, or set a server's Write mode to Read-only and preview again). A plan has an id and holds the servers its preview confirmed; a mismatch is refused. The servers end serving the clients of the imported subnets the same, and what such a client meets is compared on every server against every other whether or not the file brings it: every object the file brings or the import changes; every client class any server has, and the order of all of them; each shared network the import writes into or an imported subnet stands in, and every subnet any server has in it; the server-wide settings that decide what a client is given; the reservations of the global level where a compared subnet has `reservations-global` in force or a server has `early-global-reservations-lookup` on (Kea then reads the client classes of a global reservation before it picks a subnet, whatever `reservations-global` says); every option definition of the global level and of each client class, in every space, its name too, whether or not anything uses it, since a definition decides which option a name means, what `.exists`, `.hex`, `.text` and a sub-option see, and whether Kea answers at all (a client that sends one byte of option 126 gets no answer from a server that defines 126 as `uint16`, though nothing there names 126); so two servers that differ in a definition neither uses are refused until the definitions are made the same. Every key Kea's grammar takes (3.0, 3.2, 3.3) at the top of the configuration, in a shared network, a subnet, a pool, a delegated-prefix pool and a client class is in exactly one of `COMPARED` (with how) and `NOT_COMPARED` (with why); a top-level key in neither is compared as it is written. Each configuration is compared as Kea reads it and never as it is typed (`_as_kea_reads`): an option's name is its code (`dhcp_options.option_code`: the configuration's own definitions, then Kea's own table of standard options, `jen/data/kea_standard_options.json`, every name of which was given alone to real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4); an option's value is the bytes Kea sends for it (`_wire`), so text and hex of one value, the spellings of hex, the spellings of a whole number (`64`, `+64`, `0x40`), and the blanks, tabs and newlines Kea takes off a text field are one value; an entry that does not say `csv-format` false and that neither the configuration nor Kea's table defines is never read as hex and is compared as it is written; an address or a prefix (a subnet, a reservation's, a delegated-prefix pool's, a relay's) is compared in the form Kea answers it (`_address`, `_prefix`, `_cut`); a class test is compared without the blanks outside its quotes and with its hex literals in lower case; a class lifetime with the bounds Kea holds for it; an older class key is the new one where that server's daemon is Kea 3.0 or 3.2; `ddns-use-conflict-resolution` is `ddns-conflict-resolution-mode`; a reservation's identifier is compared in Kea's form; a `pools[].pool` by the addresses it names. A setting Kea hands down to a shared network or a subnet (`INHERITED4`, `INHERITED6`, and a shared network's `relay`) is compared by its value in force at each compared network and subnet (its own, the shared network's, the global one, the recorded default of that server's Kea version), whichever level says it; a value nobody can say (a server that did not answer `version-get`) is never the same as another, except where neither configuration says the setting. A lifetime bound is inherited by itself, and a bound nobody sets is the lifetime in force. The options a client of each compared subnet is given from the global level, its shared network and the subnet are compared by space and code. What stands under `user-context` is compared except `comment`, and never renamed. A key only one server has, outside the inherited ones, is left out only when both servers' versions call its value a default (`kea_api_config.is_default`); a server-wide setting the silent server's Kea has no record of is the same only when it is the stating Kea's default. A `""` that turns off an inherited DDNS or host-name setting, at a subnet or a pool, is a difference; a `""` boot field is not set. The sentence names an option once, by name and code. Not compared (`NOT_COMPARED_LIST`, the one list, the same words on the review page and in both guides): the interface of a subnet or shared network (and a subnet's 4o6-interface); a shared network this import does not touch, and a subnet that is neither in such a network nor in the file; the reservations of the global level while no compared subnet has reservations-global on and no server has early-global-reservations-lookup on; the hook libraries; the lease and host databases, so reservations kept in a database; the interfaces, control sockets, loggers, server tag, server identifier and data directory; the D2 connection of dhcp-ddns apart from enable-updates; multi-threading, dhcp-queue-control, parked-packet-limit, expired-leases-processing, sanity-checks, the statistics settings, config-control and dhcp4o6-port; comments, and the user-context at the top of the configuration. Known limits, each refusing with nothing written: the options `v4-dnr` (162) and `v6-dnr` (144), of a type only Kea's parser reads, written as text on one server and as hex on another; a value in a spelling Jen does not read as Kea does (a boolean as `01`, a `psid` or `ipv6-prefix` with blanks or a plus sign, a class test in other words); a setting, a relay or an option written at the shared network on one server and only in each of its subnets on another (the shared network itself is compared in force); an option marked `never-send` on one server and absent on another; `allow-address-registration` false on a kea-dhcp6 3.2 beside a 3.0, which has no such setting; a subnet a server holds under another id than the file's. An id Jen's list gives to a different prefix is refused, and a global option the configuration holds by name is not added again by its code.
**Established.** Q286 (JH, the reservations of every import on a two-server install lost; JT, JEN-QA-024). Q288 (LJ: two servers that already differed ended different, and judging a key by its path alone called a server with its own class options, subnet options, reservations or lifetime the same as one without). Q289 (NK: two servers that would end the same were refused in three shapes). Q290 (PG, PH, PJ, PO, PP, PQ, PR, PS: the comparison judged what each server's file said, not what it runs). Q291 (RL: one option by its standard name on one server and by its code on the other was refused, 66 of 89 IPv4 and 18 of 35 IPv6 standard options; RM: servers that differed in a class, a neighbor subnet or a server-wide setting the file did not bring were taken and then served differently; RN, RQ, RS: the older DDNS key, text beside hex, a hand-typed relay, a list of settings no test held to Kea's own; before release its own review found global reservations passed over under `early-global-reservations-lookup`, an unknown option read as hex, and IPv6 text in capitals refused; its last reader found a pair taken whose class tests named an option that the two servers define with two codes, and the search that followed found pairs taken where a definition nothing names kept one server from answering).
**Enforced at.** `jen/routes/subnets.py` (`_import_write_targets`, `_targets_refusal`, `_refused_ids`, `_write_candidates`, `_servers_differ`, `IMPORT_WAYS_OUT`), `jen/services/import_compare.py` (`COMPARED`, `NOT_COMPARED`, `NOT_COMPARED_LIST`, `_as_kea_reads`, `_compared`, `_wire`, `_address`, `_prefix`, `_expression`, `_wide_difference`, `_definition_differences`, `_reads`, `_read_by_tests`, `_HOLDS`), `jen/services/dhcp_options.py` (`option_code`, `entry_key`, `_levels_for`, `_load_standard`), `jen/services/kea_api_config.py` (`is_default`, `_is_pool_path`, `_same_pool`), `jen/services/win_dhcp_import.py` (`_to_kea`).
**Tests.**
- `tests/test_q286_import_plans.py::TestAllWriteTargets`
- `tests/test_q286_import_plans.py::TestTheServerThatWasConfirmed`
- `tests/test_q288_i_imports.py::TestTheServersEndWithTheSameImport`
- `tests/test_q288_i_imports.py::TestComparingTwoConfigurations`
- `tests/test_q288_j6_import_compare.py::test_LJ_what_only_the_api_server_holds_is_a_difference`
- `tests/test_q288_j6_import_compare.py::test_LJ_a_subnet_takes_what_it_inherits_from_its_shared_network_first`
- `tests/test_q288_j6_import_compare.py::TestWhatKeaWritesOutIsStillNoDifference`
- `tests/test_q288_j6_import_compare.py::TestOnePoolInTwoSpellings`
- `tests/test_q288_j6_import_compare.py::test_LJ_the_pools_of_a_real_reply_are_the_pools_that_were_sent`
- `tests/test_q288_j6_import_compare.py::test_LJ_a_live_api_server_beside_a_file_one_takes_an_import_it_already_holds`
- `tests/test_q288_j1_imports.py::TestAnIdJensListGivesToAnotherPrefix`
- `tests/test_q288_j1_imports.py::TestAGlobalOptionTheConfigurationHoldsByName`
- `tests/test_q289_i_import_compare.py::TestAFileKeaWroteItself`
- `tests/test_q289_i_import_compare.py::TestTwoServersThatReallyDiffer`
- `tests/test_q289_i_import_compare.py::TestKeasOlderNames`
- `tests/test_q289_i_import_compare.py::TestASubnetsInterface`
- `tests/test_q289_i_import_compare.py::TestTheRefusalNamesTheSetting`
- `tests/test_q289_i_import_compare.py::TestThroughTheImportPages`
- `tests/test_q290_i_compare.py::TestAnInheritedValueIsJudgedInForce`
- `tests/test_q290_i_compare.py::TestAServerWhoseVersionIsNotKnown`
- `tests/test_q290_i_compare.py::TestEveryServerWithEveryOther`
- `tests/test_q290_i_compare.py::TestTheOptionsAClientIsGiven`
- `tests/test_q290_i_compare.py::TestWhatStandsUnderUserContext`
- `tests/test_q290_i_compare.py::TestTheOrderOfTheClasses`
- `tests/test_q290_i_compare.py::TestTheWords`
- `tests/test_q290_i_compare.py::TestWhatTheOracleFound`
- `tests/test_q290_i_compare.py::TestTheCharactersKeaTakesOffAText`
- `tests/test_q290_i_mutations.py::test_PS_the_third_server_is_compared`
- `tests/test_q290_i_pages.py::test_PP_two_orders_of_the_classes_the_file_brings_are_refused_with_a_way_out`
- `tests/test_q290_i_pages.py::test_PJ_the_way_out_a_server_set_to_read_only_is_not_compared`
- `tests/test_q290_i_bounds.py::test_PS_DI9_a_bound_set_above_is_the_daemons_own_writing`
- `tests/test_q291_i_standard_options.py::TestTheDataFileIsWhatTheDaemonsAnswered`
- `tests/test_q291_i_standard_options.py::TestTheOneResolver`
- `tests/test_q291_i_standard_options.py::TestEveryCallerThatKeysAnEntry`
- `tests/test_q291_i_standard_options.py::TestNobodyElseAnswersWhatANameMeans`
- `tests/test_q291_i_standard_options.py::TestANameOfAnotherSpaceIsNotTheFamilysOption`
- `tests/test_q291_i_standard_options.py::TestTheTableThatCannotBeRead`
- `tests/test_q291_i_tables.py::TestEveryKeyOfKeaIsInExactlyOneTable`
- `tests/test_q291_i_tables.py::TestEachComparedKeyIsCompared`
- `tests/test_q291_i_tables.py::TestTheOneListOfWhatIsNotCompared`
- `tests/test_q291_i_everything.py::TestEveryClientClassIsCompared`
- `tests/test_q291_i_definitions.py::TestWhatRealKeaAnswered`
- `tests/test_q291_i_definitions.py::TestTheDefinitionsAClassTestReads`
- `tests/test_q291_i_definitions.py::TestADefinitionNobodyReads`
- `tests/test_q291_i_definitions.py::TestWhereATestSaysAnOption`
- `tests/test_q291_i_everything.py::TestEverySubnetOfATouchedNetworkIsCompared`
- `tests/test_q291_i_everything.py::TestTheServerWideSettingsAreCompared`
- `tests/test_q291_i_everything.py::TestThreeServers`
- `tests/test_q291_i_wire.py::TestOneValueAsTextAndAsHex`
- `tests/test_q291_i_wire.py::TestOneClassTypedTwoWays`
- `tests/test_q291_i_wire.py::TestOneNetworkTypedTwoWays`
- `tests/test_q291_i_wire.py::TestAnAddressTypedTwoWays`
- `tests/test_q291_i_words.py::TestOneOptionIsOneOption`
- `tests/test_q291_i_words.py::TestTheWordsOfADifference`
- `tests/test_q291_i_rules.py::TestTheReservationModesOfKeaDhcp4`
- `tests/test_q291_i_rules.py::TestRapidCommitOfKeaDhcp6`
- `tests/test_q291_i_rules.py::TestTheDefinitionsABroughtClassUses`
- `tests/test_q291_i_rules.py::TestAnOptionOfTheNetworkForSomeClassesOnly`
- `tests/test_q291_i_rules.py::TestAKeaVersionJenHasNoRecordOf`
- `tests/test_q291_i_rules.py::TestOverApiReachesTheSentence`
- `tests/test_q291_i_pages.py::TestTheReviewPageSaysWhatWasCompared`
- `tests/test_q291_i_pages.py::TestARefusalThroughThePage`
- `tests/test_q291_i_pages.py::TestBothWaysOutAreDoneAsWritten`
- `tests/kea_compat/test_q291_standard_options.py::test_RL_every_standard_option_name_means_the_code_the_data_file_says`

### IMPORT-002 - A plan whose subnets are written is not discarded or rewritten
**Rule.** Preview, Apply and Review of a plan whose subnets are written lead to the page of waiting imports, which has the retry, and a second upload does not orphan it. Plans are held in memory for thirty minutes and do not survive a restart of Jen.
**Established.** Q286 (JU: Preview again after a failed restart threw the reservations away).
**Enforced at.** `jen/routes/subnets.py` (`_get_import_plan`, `import_waiting`).
**Tests.**
- `tests/test_q286_import_plans.py::TestAWaitingPlan`
- `tests/test_q286_merge.py::TestJUTheServersPageLinksTheWaitingImport`
- `tests/test_q288_i_imports.py::TestApplyOnAWaitingPlan`

### IMPORT-003 - A document an importer makes for Kea uses only keys every supported Kea accepts
**Rule.** A class guard is written as `client-classes`, which kea-dhcp4 3.0, 3.2 and 3.3 take; the older `client-class` is refused by 3.3. What Kea's configuration already has under the older names is left as it is (since Q291 what is written beside it has the newer name, as everywhere in Jen: CFG-021).
**Established.** Q286 (found while the importers of the pass on Q285 were mended).
**Enforced at.** `jen/services/kea_config_edit.py` (`_write_attachment`).
**Tests.**
- `tests/test_q286_merge.py::TestJYTheImporterNamesKeaTakes`

### IMPORT-004 - A mutator of a Kea document returns a copy except inside `editing_in_place` on that very object
**Rule.** An importer may edit its own working copy in place so that thousands of subnets take seconds; every other caller of a mutator still gets a copy and its argument is left as it was.
**Established.** Q286 (JZ: the importer's work grew with hosts times subnets).
**Enforced at.** `jen/services/kea_config_edit.py` (`editing_in_place`, `_working_copy`).
**Tests.**
- `tests/test_q286_merge.py::TestJZAnImportIsNotQuadratic`

### IMPORT-005 - An IPv4 import keeps Kea's class of a name, and writes no guard or member() of a class it did not write
**Rule.** A class kea-dhcp4 already has is never replaced by an import. A pool or subnet whose class cannot be written is imported unguarded and named; no class whose `member()` names such a class is written; a class a guard names is written even with Client classes unticked.
**Established.** Q288.
**Enforced at.** `jen/services/win_dhcp_import.py` (`_to_kea`).
**Tests.**
- `tests/test_q288_m_importers.py::TestAClassDroppedLateLeavesNothingBehind`
- `tests/test_q288_m_importers.py::TestKeasOwnClassOfANameIsKept`

### IMPORT-006 - The reservations an import writes are ones Kea takes together
**Rule.** One reservation per client, and per address unless `ip-reservations-unique` is false; the one left out is named.
**Established.** Q288.
**Enforced at.** `jen/services/win_dhcp_import.py` (`_to_kea`).
**Tests.**
- `tests/test_q288_m_importers.py::TestASecondReservationOfOneAddressOrClientIsLeftOut`

### IMPORT-007 - A host's next-server and filename reach its reservation, and what a reservation or class cannot hold is named
**Rule.** A statement the IPv4 or IPv6 importer reads is carried or named with its line; a lifetime or timer a reservation or class cannot hold is never dropped silently.
**Established.** Q288.
**Enforced at.** `jen/services/isc_dhcp_import.py`, `jen/services/isc_dhcp6_import.py` (`group_leftovers`), `jen/services/win_dhcp_import.py`.
**Tests.**
- `tests/test_q288_m_importers.py::TestNextServerFilenameAndLifetimesReachTheirHosts`
- `tests/test_q288_m_importers.py::TestAnIPv6LifetimeThatGoesNowhereIsSaid`

### IMPORT-008 - DHCPv4 options 43 and 150 are written so that kea-dhcp4 takes them and sends what was typed
**Rule.** 43 and 150 are written as bytes unless a definition reads the text; 43 written as bytes gets a binary definition where the configuration has none and does not use 43 for sub-options.
**Established.** Q288.
**Enforced at.** `jen/services/dhcp_options.py` (`kea_form`, `add_definition43`).
**Tests.**
- `tests/test_q288_m_options4.py::TestEveryCatalogOptionHasOnePinnedForm`
- `tests/test_q288_m_options4.py::TestOption43HasADefinitionToBeSentWhole`
- `tests/kea_compat/test_q288_m_importers.py::TestARealKeaDhcp4TakesEveryCatalogOption`

### IMPORT-009 - Confirm writes what its page showed, once
**Rule.** The Confirm form carries a digest of the previewed candidates, reservations and subnet entries, and Apply refuses any other; a second Apply or retry of one plan while one runs is refused.
**Established.** Q288 (LN: one upload previewed in two tabs wrote what the second showed from the first's button).
**Enforced at.** `jen/routes/subnets.py` (`_preview_digest`, `_one_at_a_time`).
**Tests.**
- `tests/test_q288_i_imports.py::TestTheConfirmBelongsToItsPage`

### IMPORT-010 - A waiting import can be finished after its operator mended what stopped it
**Rule.** The retry asks whether the imported subnets are there (reservations in Kea's file: on every server a change goes to; in the hosts database: on the confirmed servers a change still goes to), never whether a file or the server list is unchanged; the waiting page lists what waits and can discard it.
**Established.** Q288 (MK, LO).
**Enforced at.** `jen/routes/subnets.py` (`import_windows_apply_reservations`, `import_waiting`, `import_waiting_discard`).
**Tests.**
- `tests/test_q288_i_imports.py::TestWhatTheRetryAsks`
- `tests/test_q288_i_imports.py::TestAPlansLifetime`

### PLUGIN6-001 - A row a plugin stores for a subnet says which family its subnet id is
**Rule.** An IPv4 subnet id and an IPv6 subnet id are two numberings: IPv6 subnet 1 is not IPv4 subnet 1. Every row of IPAM Lite's tables carries `family`, every statement on them in a bundled plugin
names it or is on the test's reviewed list with its reason, and a plugin that reads those tables for IPv4 asks for `family=4` (falling back to the old read only on MySQL's 1054, an IPAM Lite before
1.10.0, which holds IPv4 only). An IPv6 subnet is judged with `can_access_subnet6` or `api_key_can_access_subnet6`, never by handing its id to an IPv4 helper.
**Established.** Q285 (IPAM Lite 1.10.0; DNS Sync 1.3.3, Host Watchdog 1.3.2 and Network Discovery 1.5.0 read its entries).
**Enforced at.** `plugins/ipam/plugin.py` (`_load_entries`, `_subnet6_or_404`, `_api_subnet6`); `jen/plugin_api.py` (`get_accessible_subnet6_map`, `api_key_can_access_subnet6`).
**Tests.**
- `tests/test_q285_ipam6_pure.py::TestEveryStatementNamesItsFamily`
- `tests/test_q285_ipam6_pure.py::TestSizesAreArithmetic`
- `tests/test_q285_ipam6_pure.py::TestThePluginApiAdditions`
- `tests/test_q285_ipam6.py::TestAnIpv6SubnetIdIsNotAnIpv4SubnetId`
- `tests/test_q285_ipam6.py::TestAnAccountLimitedToSomeSubnets`
- `tests/test_q285_ipam6.py::TestTheTwoPluginsReadIpv4Only`

### PLUGIN6-002 - No bundled plugin scans IPv6, a wake is one IPv4 broadcast, and a DUID is never read as a hardware address
**Rule.** Network Discovery's IPv6 is a passive view: no network object of IPv6 is walked, no `-6` command runs but `ip -6 neigh show`, no IPv6 socket is opened and no multicast address appears in
the plugin. Wake & Actions sends the one IPv4 broadcast magic packet it always sent; a host kea-dhcp6 reserves by DUID is listed as not wakeable. Presence's only IPv6 transmission is one unicast UDP
datagram to an address it already holds for a tracked device. Neither plugin derives a hardware address from a DUID.
**Established.** Q285 (the maintainer's decision of 2026-12-25: all three plugins, each in the way its job allows).
**Enforced at.** `plugins/network-discovery/plugin.py` (`_neighbor_table6`, `passive_rows`); `plugins/wol/plugin.py` (`_send_wake`, `ipv6_wake_rows`); `plugins/presence/plugin.py` (`_ipv6_pass`, `_send_probes6`).
**Tests.**
- `tests/test_q285_plugins_pure.py::TestDiscoveryNeverSweeps`
- `tests/test_q285_plugins_pure.py::TestWolSendsWhatItAlwaysSent`
- `tests/test_q285_plugins_pure.py::TestPresenceIpv6Pass`

### PLUGIN6-003 - With IPv6 off a bundled plugin draws the page it drew before and asks kea-dhcp6 nothing
**Rule.** With `ipv6_enabled` off, Wake & Actions, Presence and Network Discovery draw their earlier page byte for byte (held against the stored pages of the versions before), with every kea-dhcp6
read made to raise, and IPAM Lite has no IPv6 section, no link, and answers 404 on every IPv6 URL of its own.
**Established.** Q285.
**Enforced at.** `jen/plugin_api.py` (`ipv6_enabled`); each plugin's own gate (`plugins/ipam/plugin.py::_ipv6_on`).
**Tests.**
- `tests/test_q285_plugins_pages.py::TestWolIpv6OffIsTheOldPage`
- `tests/test_q285_plugins_pages.py::TestPresenceIpv6OffIsTheOldPage`
- `tests/test_q285_plugins_pages.py::TestDiscoveryIpv6Off`
- `tests/test_q285_ipam6.py::TestIpv6Off`

### PLUGIN6-004 - No IPv6 row is written while a running plugin would read it as IPv4
**Rule.** IPAM Lite refuses to save, edit, import or designate an IPv6 entry while a loaded plugin that reads `ipam_static_entries` is older than the first version that knows `family` (DNS Sync 1.3.3, Host Watchdog 1.3.2, Network Discovery 1.5.0), and names it. A plugin IPAM does not know blocks nothing, IPv4 writes and deletes are not blocked, and an unreadable list of running plugins refuses.
**Established.** Q286 (the second half of JX).
**Enforced at.** `plugins/ipam/plugin.py` (`_FAMILY_AWARE_READERS`, `_old_readers`, `_reader_refusal`); `jen/plugin_api.py` (`loaded_plugins`).
**Tests.**
- `tests/test_q286_ipam.py::TestAnOlderReaderBlocksIpv6Writes`
- `tests/test_q288_r_mutations.py::TestAListOfPluginsThatCannotBeAskedRefuses`

### PLUGIN6-005 - A MAC taken from a client's own DUID is not a second fact about that client
**Rule.** A client has one DUID, often made from one interface, and uses it on every interface. Where a holder's hardware address equals the one inside its DUID, an IPAM entry that carries another MAC is "cannot be told", never "another client". A MAC of another source and another DUID still are another client.
**Established.** Q288 (pass on 7.4.0-beta.5, row ML).
**Enforced at.** `plugins/ipam/plugin.py` (`_same_client6`).
**Tests.**
- `tests/test_q288_p_ipam.py::TestOneClientTwoInterfaces`
- `tests/test_q288_p_ipam.py::TestOneClientThroughTheApp`
- `tests/test_q285_ipam6_pure.py::TestOneClientTwoNames`

### PLUGIN6-006 - State a plugin made while IPv6 was on is judged when IPv6 is switched off, not left
**Rule.** A pass that owns stored rows created only while IPv6 is on keeps running with IPv6 off, asks kea-dhcp6 nothing, judges them on IPv4 alone and removes them. Presence's held expiries are the case.
**Established.** Q288 (row LQ).
**Enforced at.** `plugins/presence/plugin.py` (`_neighbor_tick`, `_held_pass`).
**Tests.**
- `tests/test_q288_p_presence.py::TestSwitchedOffWhileHeld`

### STORE-001 - A policy of several rows is saved whole or not at all, and the page says which
**Rule.** A settings POLICY that is more than one row (login rate limiting: attempts, lockout minutes, mode; the session timeout: minutes, enabled; the global alert settings; the report settings) is written by `user.set_global_settings` in ONE transaction, and a route says "saved" and writes its SAVE audit row only when the writer answered True; a single-row policy tests `set_global_setting`'s answer the same way. A False is logged by the writer and shown by the route as an error, never as success, and the previous policy stays in force.
**Established.** Q226 (the beta.11 review's P2 #5: three commits per policy, and "Rate limiting settings saved." with every write failed). Q227 (AM21: the IPv6 switch flashed "enabled" or "disabled" whatever its write answered - it says saved only when `set_global_setting` answers True, and says which state Jen stays in when it does not).
**Enforced at.** `jen/models/user.py::set_global_settings` (one `executemany`, one commit); the six policy routes (`save_rate_limit`, `save_session_settings`, `save_alert_global`, `save_report_settings`, `save_device_settings`, `save_audit_retention`), held by an `ast` test that no bare `set_global_setting(...)` statement is in them. The other settings writers under `jen/routes/` (display preferences, infrastructure facts) are not policies and are not under this rule yet. (Q227) `toggle_ipv6` in `jen/routes/settings/infrastructure.py` is a single-row policy under this rule: it tests the writer's answer (`IPV6_NOT_SAVED`).
**Tests.**
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestAPolicyIsSavedWholeOrNotAtAll`
- `tests/test_auth.py::TestAPolicySaveThatFailsSaysSo`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheIpv6SwitchSaysSavedOnlyWhenItIs`

### STORE-002 - One function says which configuration changes wait
**Rule.** The Updates line, Health and the Servers page ask `config_revisions.waiting_changes`; a record that cannot be read is never "nothing waits"
**Established.** Q290 (the pass on 7.4.2: PZ, the Updates line and its neighbors told different stories).
**Enforced at.** `jen/services/config_revisions.py` (`waiting_changes`, `waiting_sentences`).
**Tests.**
- `tests/test_q290_p_waiting.py::test_pz_one_function_answers_what_waits`
- `tests/test_q290_p_waiting.py::test_pz_a_record_that_cannot_be_read_is_never_none_waiting`

### FORM-003 - A page says Kea restarts only where it does, and one template says it
**Rule.** Whether a change restarts Kea is said by the macros of `templates/_restarts.html`, from the write mode of every server the change goes to (`subnets._write_modes`): a server on Live API is not restarted, and a page whose change goes to both says which servers are. No other template says that a change restarts Kea
**Established.** Q290 (QA 3 and QQ: pages said "and restarts Kea" for a change sent over Kea's API, which restarts nothing).
**Enforced at.** `templates/_restarts.html`; `jen/routes/subnets.py` (`_write_modes`).
**Tests.**
- `tests/test_q290_p_restarts.py::test_qq_what_the_one_place_says`
- `tests/test_q290_p_restarts.py::test_qq_no_other_template_says_that_kea_restarts`
- `tests/test_q290_p_restarts.py::test_qq_control_the_source_test_sees_the_sentences_it_is_for`

### LEAK-001 - A route never shows what a broad `except` caught
**Rule.** (Q190, second half:) an ADDRESS is shown by one helper, `auth.shown_url` - scheme, host and port, never user-info, a path or a query - in every flash, audit row, log line and incident, and text Jen did not write (a `requests` message) goes through `auth.scrub_urls`; `tests/test_invariant_sweeps.py` S14 refuses a route that formats a `*url` name into text without it (the reviewed list is empty). 
In `jen/routes/`, the name bound by `except Exception as e` is used only to log or to name its class: the text of a driver, `requests` or SSH error carries URLs with their query strings, account and
host names and paths. The reviewed list is empty.
**Established.** Q171 (sweep S11; the older line scanner in `test_no_raw_exception_leaks.py` stays), Q172 (an alert channel's token, webhook URL or password is redacted from `alert_log.error`, the event detail, the log and the test button; a transport error is stored by class). Q224 (AJ12: a container under a secret-named key is masked whole in the bundle's one pass; AJ13: a spaced key is a secret name). Q226 (AL2: the Alerts page carried every channel's DECRYPTED config into a `<script>` block for every admin; the page carries `_shown`'s copy, every write-only key blank, and the edit form says the secret is saved). Q227 (AM1, AM7: `_shown` blanked the declared type's write-only keys and printed every key it did not know, so a config stored under another type, an extra key or an unknown type reached the page - it is an allowlist now, `SHOWN_KEYS`, and no shown key is write-only under any type).
**Enforced at.** The route that catches: `logger.exception(...)` and a fixed sentence; the two Health runners (`run_checks` and `readiness_checks`, Q204 AT2) log a check's exception through `_log_err` and the row carries `CHECK_ERRORED_DETAIL`; and what a masker hides is decided by ONE definition of a secret key, `jen/services/secret_keys.py::is_secret_key` (Q204 AT4: the config-history diff and download, the authoring preview and the support bundle all ask it). `SHOWN_KEYS` / `_shown` in `jen/routes/settings/alerts.py` (Q227: the Alerts page carries only the keys it names).
**Tests.**
- `tests/test_health_center.py::TestARunnerNeverShowsWhatACheckRaised`
- `tests/test_secret_keys.py::TestEveryMaskerUsesIt`
- `tests/test_secret_keys.py::TestNoSecondKeyListExists`
- `tests/test_invariant_sweeps.py::TestS11ARouteNeverShowsWhatABroadExceptCaught`
- `tests/test_invariant_sweeps.py::TestS14AnAddressIsShownByOneHelper`
- `tests/test_invariant_sweeps.py::TestS14bAServiceShowsAnAddressByTheHelperToo`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestTwoValuesThatPrintAlikeAreSaidSo`
- `tests/test_direct_socket_lock.py::TestTheTwinRefusalShowsTheAddressThroughTheHelper`
- `tests/test_url_never_carries_a_password.py::TestTheDnsProvidersAddressAndTheRestOfQ191`
- `tests/test_url_never_carries_a_password.py::TestShownUrl`
- `tests/test_url_never_carries_a_password.py::TestTheSecondPassOfQ190`
- `tests/test_url_never_carries_a_password.py::TestTheKeaClientNeverPrintsALegacyPassword`
- `tests/test_q171_access.py::TestDdnsLookupErrorNeverCarriesTheProviderUrl`
- `tests/test_alert_delivery.py::TestAChannelsSecretNeverLandsInText`
- `tests/test_no_raw_exception_leaks.py::TestNoUnexplainedRawExceptionLeaksInRoutes`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestTheBundleMasksAContainerAndASpacedName`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestAChannelsSecretIsWriteOnly`
- `tests/test_the_alerts_page_keeps_its_secrets.py::TestThePageCarriesNoSecret`

### LEAK-002 - Kea's refusal of a configuration carries none of its values
**Rule.** Kea repeats what it refuses: a string with a character it does not take is quoted whole, and it can be a password. Every answer of Kea's to a configuration Jen gives it (`-t` in the helper and in
the script for a host without one, `config-test`, `config-set`, and the line of Kea's log the helper quotes after a restore) passes `without_values` with THE DOCUMENT Kea was given, on Kea's whole text, before
it is cut into lines or to a length. Every string value of the document of four characters or more, and every piece of it between two colons, goes wherever it stands, quoted or not; then every quoted text goes, unless it is the plain name of a key
of the document that is no value of it, or a directory Kea was built with. No sentence of Kea's is listed. The place and the reason stay. Jen does it again where it reads the answer of a Kea host, which may run an older helper.
**Established.** Q291 (C2-G1: the fallback to Kea's last lines, built in the same Q, showed a second API user's password on the Options page; the lines with Kea's word for an error did it before, for a value
Kea's parser quotes).
**Enforced at.** `jen/services/kea_says.py` (`without_values`), its copy in `jen-kea-helper` (`_run_kea_test`, `_reload_daemon`) and in the script of `kea_authoring.render_author_config_script`;
`kea_readiness.with_way_out(text, document)`, which `kea_host._from_helper_test`, `kea_host._parse_legacy_script_out` and `kea_api_config.test` ask; `kea_api_config._set_until_answered`.
**Tests.**
- `tests/test_q291_p_kea_says.py::TestNoValueIsInAnyAnswer`
- `tests/test_q291_p_kea_says.py::TestTheThreeCopies`
- `tests/test_q291_p_kea_says.py::TestTheHelperAndTheScript`
- `tests/test_q291_p_kea_says.py::TestEveryWayIntoJen`
- `tests/test_q291_p_kea_says.py::TestWhatIsShownAndKept`

### STATE-001 - A new state on a stored object is a definition
**Rule.** Adding a state, flag or field to a stored object changes what the object means: every reader handles it, pinned by a source test over every reader of the object.
**Established.** Q161.
**Enforced at.** The reader-census source test of the record.
**Tests.**
- `tests/test_investigation_logging.py::TestEveryReaderOfTheRecordHandlesDamaged`

### IDENT-001 - An invariant is enforced at the choke point its writes pass through, never on a list of callers
**Rule.** A rule about what may be written is checked in the one function every such write ends in; a check repeated in each route is a list, and the route that is added next will not have it.
**Established.** Q164.
**Enforced at.** `AppConfig._write_parser` and `kea_host.apply_config`.
**Tests.**
- `tests/test_identity_guard.py::TestTheIdentityInvariantHasOneChokePointInTheSource`
- `tests/test_identity_guard.py::TestTheKeaFileHasOneChokePointInTheSource`

### LOG-001 - Where kea-dhcp4 writes its log is one definition, and every reader of that log asks it
**Rule.** The file Jen reads for the daemon's log is `kea_log_trace.log_path_for(config)`: the `kea-dhcp4` logger's own first file output that the host's helper would read, else `[kea] dhcp4_log_path`
when it would, else nothing - asked per server (`log_tail.path_for`) by the Problems inbox sweep, Trace, Explain and the investigation arm. No reader reads the configured path itself, and a
Health row that cannot read the log says WHICH file was missing (the one it tried), not "check SSH".
For kea-dhcp6 (Q283) the same rule with `service="dhcp6"`: the `kea-dhcp6` logger of the `Dhcp6` section, else `[kea6] dhcp6_log_path`, under its own cache key.
**Established.** Q175 (the sweep read the configured path for 1447 sweeps of a host whose logger wrote to stdout, while the arm already asked the daemon's own logger).
**Enforced at.** `kea_log_trace.log_path_for`, through `log_tail.path_for`.
**Tests.**
- `tests/test_kea_log_trace.py::TestNothingElseReadsTheConfiguredLogPath`
- `tests/test_kea_log_trace.py::TestLogPathForIsTheLoggersOwnFile`
- `tests/test_q283_k.py::TestWhereKeaDhcp6WritesItsLog`
- `tests/test_q283_k.py::TestNothingElseReadsTheDhcp6LogPath`
- `tests/test_log_tail.py::TestPathForIsWhereTheServersOwnLoggerWrites`
- `tests/test_client_problems_db.py::TestTheSweepReadsTheFileTheServersLoggerWrites`
- `tests/test_health_liveness.py::TestTheSweepRowSaysWhatTheErrorMeans`

### DNS-CRED-001 - A credential stored for one DNS provider is never reused for a different provider
**Rule.** `[ddns] api_token` is kept only for the provider it was typed for: a provider switch, the remove-token checkbox, or a provider with no credential (`ssh`, `generic`, `none`) removes it, and a switch with
nothing typed says so. A provider's block shows only its own saved endpoint and says "(unchanged)" only for the token it holds, and a lookup never sends an empty credential.
**Established.** Q177 (the beta.7 review: a Technitium token was stored as the Pi-hole password and POSTed to the Pi-hole URL).
**Enforced at.** `save_infra_ddns`'s `_apply` (the one place the token is written or kept) and `_provider_lookup`.
**Tests.**
- `tests/test_ddns.py::TestACredentialBelongsToItsProvider`

### LOG-IDENTITY-001 - A cached log result is reused only for the same effective Kea endpoint
**Rule.** The 3 s log-read cache and the path cache are keyed by the server's identity (host, user, config path) as well as its id; a server edited to point at a different host under the same id is never answered
with the old host's lines. A display name is not part of the identity.
**Established.** Q177.
**Enforced at.** `log_tail.identity`, used by `log_tail.tail` and `log_tail.path_for`.
**Tests.**
- `tests/test_log_tail.py::TestAReadBelongsToItsEndpoint`

### PROBLEMS-IDENTITY-001 - Persisted Problems progress is never reused after the identity of its source server changes
**Rule.** The sweep's watermark, last read, last error, misses, clock offset and log path are the progress of one endpoint. The sweep records the server's identity and, when it changes, deletes every progress key of that
id in one transaction before the next read and starts the server afresh; historical rows are kept; a first sight only records the identity.
**Established.** Q177.
**Enforced at.** `client_problems._reset_if_endpoint_changed`, called by the sweep before any of a server's progress is read; `_SERVER_KEY_PREFIXES` is the one list of what progress is.
**Tests.**
- `tests/test_client_problems_db.py::TestProgressBelongsToItsEndpoint`

### DDNS-STATUS-001 - DDNS status distinguishes an absent configuration, an unavailable observation and a loaded hook whose behavior is unknown
**Rule.** The Status tab's mode is `none` only when the config was read and nothing is configured, `unknown` when it could not be read, and `hook` when a run_script hook is loaded and D2 is off; an explicit
`[ddns] mode` (including `none`) wins; D2, hook and provider stay separate facts.
**Established.** Q176 (unknown), Q177 (explicit none, hook).
**Enforced at.** `jen/routes/ddns.py::_ddns_mode`.
**Tests.**
- `tests/test_ddns.py::TestTheModeSaysWhatItKnows`

### CRED-002 - A kept secret is kept only for the endpoint it was typed for
**Rule.** A form that keeps a blank secret keeps it only while the endpoint it names is the same place (`auth.same_endpoint`: scheme, host and port - never the path or the query; a bare host has no default port). A secret that is SPENT on a path is compared with the path and the query too (`auth.same_destination`, Q228): an OIDC client secret (the issuer's path selects the realm or the tenant whose token endpoint receives it, and a changed client ID is another registration), a webhook's header value and an ntfy token. (Q229) The path is compared as the transport dials it: a webhook's as written (`/team-a` and `/team-a/` are two paths), an issuer's and an ntfy server's without the trailing slash their senders drop (`auth.same_issuer`, `_endpoint`). An SMTP password is kept only for the same user name, and only while STARTTLS still verifies if it did. And the rule holds at the SEND: an alert is posted to the saved address with no redirect followed (`alerts._post`), and an SMTP channel's STARTTLS verifies the server's certificate and name before `login` (`alerts._smtp_tls_context`; a channel may opt out by its own tick box). A blank OPTIONAL secret with nothing stored to keep - another type of channel, or a stored config that cannot be read - is none, never a secret to carry, and a save that kept nothing says which fields are empty.
Two behaviors, by consequence. A LOOKUP credential (the DDNS token) is REMOVED when the provider or its address changes, with a warning, and never sent to the new place. A CONNECTION credential (the Kea API,
Kea6, D2, an additional server's, Kea's database, Jen's database) is REQUIRED for a new endpoint: the form refuses a blank password with one sentence and writes nothing; "Inherit", where a form has one, is the way out.
A password a form INHERITS (Kea6 and D2 use the Kea API's when they have none of their own, and "Inherit" removes theirs) stays with the Kea API's HOST: another port of the same host is the same Kea,
a different host needs its password typed, "Inherit" included (`auth.same_host`, `infrastructure._inherited_secret_refusal`). A genuinely new additional-server row takes the primary's password only through its own "Share the primary's API password" box (CRED-003; Q178 let it inherit silently), and the setup wizard
and the probe are the superadmin's deliberate tests of a typed address (an admin's probe is limited to the host Jen already reaches, over no weaker scheme - `auth.no_weaker_scheme`, RBAC-004). A form that offers "Inherit" AND a password box gets one
answer: ticking both is refused (`infrastructure._one_answer_for_a_secret`), and the checks judge the EFFECTIVE secret.
(DNS-CRED-001 is the provider-level half of the same rule; CRED-004 is the definition every form's check now agrees with.)
**Established.** Q178 (the beta.8 review: Technitium at A to Technitium at B kept A's token, and six more forms kept a blank password across a new URL or host). Q226 (AL3: the alert channel's write-only secrets - the SMTP password, a Telegram or ntfy token, a webhook header, a Slack or Discord webhook URL, the Pushover pair - are kept on a blank only while the channel names the same place; for e-mail the place is the server, its port AND whether STARTTLS is on, since a kept password sent in clear is a secret sent somewhere it was not typed for; a blank for a new place is REFUSED with the field named). Q227 (AM5: the OIDC client secret was kept on a blank whatever the issuer became - it is kept only for the same issuer, and a blank after the issuer changed is refused with the field named. AM6: a channel whose stored settings cannot be read kept nothing and saved an empty secret - a blank is refused. AM1, AM23: a generic webhook's URL carries its token in the path or the query, so it is write-only like the Slack and Discord ones. And a channel with no stored secret can change its place: there is nothing to carry).
**Enforced at.** `auth.same_endpoint`, through `infrastructure._secret_for_new_endpoint` (every connection route, before its write) and `save_infra_ddns`'s `_apply`; `_kept_secrets` / `_endpoint` in `jen/routes/settings/alerts.py` (Q226); `save_oidc` in `jen/routes/settings/security.py` (Q227: `auth.same_endpoint` over the stored and the typed issuer).
**Tests.**
- `tests/test_same_endpoint.py::TestSameEndpoint`
- `tests/test_kea_connection_forms.py::TestTheKeaApiForm`
- `tests/test_kea_connection_forms.py::TestTheKea6Form`
- `tests/test_kea_connection_forms.py::TestTheD2Form`
- `tests/test_kea_connection_forms.py::TestAnAdditionalServer`
- `tests/test_kea_connection_forms.py::TestTheDatabaseForms`
- `tests/test_kea_connection_forms.py::TestAPasswordTheFormInheritsStaysWithTheKeaHost`
- `tests/test_kea_connection_forms.py::TestOneAnswerForASecret`
- `tests/test_ddns.py::TestADifferentEndpointIsNotTheSameProvider`
- `tests/test_a_bounded_number_is_read_as_it_is_written.py::TestAChannelsSecretIsWriteOnly`
- `tests/test_the_alerts_page_keeps_its_secrets.py::TestABlankSecretIsKeptOnlyForTheSamePlace`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestAKeptSecretStaysWithWhatItWasTypedFor`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestARedirectIsNotFollowed`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestStartTlsVerifiesBeforeThePasswordIsSent`
- `tests/test_a_page_carries_only_what_it_names.py::TestTheOidcSecretStaysWithItsIssuer`
- `tests/test_a_secret_stays_with_its_destination.py::TestTheDestinationIsThePlaceAndThePath`
- `tests/test_a_secret_stays_with_its_destination.py::TestTheOidcSecretStaysWithItsIssuerAndItsClient`
- `tests/test_a_secret_stays_with_its_destination.py::TestAKeptSecretIsJudgedByTheWholeAddress`
- `tests/test_a_secret_stays_with_its_destination.py::TestABlankOptionalSecretIsNone`

### CRED-003 - An additional server takes the primary's password only on purpose, and an inherited secret is named
**Rule.** (Q179; the note-only wording is SUPERSEDED by CRED-004 - an inherited secret on a different host is no longer used, it is refused and named.) The form COPIES the primary's password into a NEW
additional-server row only through its own checkbox ("Share the primary's API password"), marked `api_pass_shared = 1`; ticking it AND typing a password is refused ("Choose one"). A row that keeps a
password keeps the one its connection resolves, so moving it to a new address needs the password typed (an IPv6 address on the host it was on, or on the API address's host, is not moved).
**Established.** Q179 (the beta.9 review), Q180 (the beta.10 review: the derivation kept the fallback, so an unticked box still sent the primary's password; CRED-004 removes it).
**Enforced at.** `infrastructure.save_extra_servers`' `_rewrite_extra_servers`; the Doctor's `endpoint-has-no-credential` and `credential-shared-same-host` (`config_doctor._check_credential_endpoints`).
**Tests.**
- `tests/test_config_doctor.py::TestEndpointCredentials`
- `tests/test_kea_connection_forms.py::TestAnAdditionalServerUsesTheCredentialItIsGiven`

### CRED-004 - A secret is used at its own endpoint or inherited by a daemon on the same host; `credentials.resolve` is the one definition
**Rule.** Which password Jen sends to which endpoint is decided in ONE pure function, `credentials.resolve(parser)`, and every consumer asks it: `AppConfig.apply` (the KEA6, D2 and KEA6_DB globals),
`derive_kea_servers` (each server's `api_pass`, `api6_pass`, `api_d2_pass` and their `*_withheld`), `kea._endpoint_for`, the Configuration Doctor and the Health row "Every endpoint has a credential". A
secret is used at its OWN endpoint, or inherited by another daemon ON THE SAME HOST (`auth.same_host`: another port of that host is the same box); an endpoint on a different host with no secret of its own
has NONE - never its neighbor's, and `_endpoint_for` answers with a sentence and sends nothing. A blank `api_pass =` is an explicit no-credential; an ABSENT key is "inherit, if the host is the same". The URL and the USER are decided by the same function under the same three readings (a value is its
own; a present-blank key is explicit - no endpoint, no user, no password; an absent key inherits: the url from the parent in CA mode and nothing in direct mode, the password on the same host only, the user on
the same host or alongside a password the endpoint owns - and NOT beside a PRESENT-BLANK password, which says "no authentication" and so sends no user and no Authorization header - a user TYPED beside it is the endpoint's own and is sent; a database keeps its user; the present-blank case only - an absent password on a primary that has none leaves the user, and an endpoint on its host sends `Basic user:` like the primary), and the transport reads only those resolved fields: what `resolve` returns is what `requests.post` receives, and nothing downstream may change it. The Kea6 database is an endpoint like the rest: a present-blank `[kea6_db] host =` is "no Kea6 database" and a withheld password is none - `models/db.py` opens no pool and no connection for either, and Health says so.
The writer asks one more question for every write (`AppConfig._write_parser` through `credentials.move_refusal`, never per form): a saved password does not FOLLOW an endpoint to a new host, and does not
appear on a SECOND host, unless it was typed in this request (`mutate(fn, typed=...)`). A legacy endpoint that inherited its parent's password across hosts (an extra server since 5.10; Kea6, D2, the Kea6 database and a server's IPv6 and D2 endpoints) is converted ONCE PER INSTALL, audibly,
at `create_app` (`credentials.materialize`, gated on `[jen] credential_model = explicit` IN jen.config, written in the same atomic write as the copies - the marker is in the file it describes, so a restored older database
changes nothing and a restored pre-beta.11 config converts again, correctly; a fresh install (installer, wizard, container) is born with it; the settings key beta.11 wrote is read once more, by `already_converted`: the copy, a `<key>_shared` marker, one `CONFIG_MIGRATION` audit row each); a later change of the parent's
password does not follow it, and a section left WITHOUT a key afterward is never filled in at a restart. An explicit blank (`api_pass =`, the forms' "No password" boxes) is how a Kea with no
authentication is said, and nothing is withheld from it. `Set up direct socket` keeps a daemon's password as its own copy when the address it moves to is the same box spelled differently.
**Established.** Q180 (the beta.10 review - and the four before it: beta.7 provider switch, beta.8 same-provider URL change, beta.9 inherit plus typed and an extra server without a key, beta.10 the
unchecked share box and the extra server's IPv6 and D2 endpoints: one defect, a fallback written in a different place each time); Q181 (the transport reads only resolved fields); Q182 (every
exemption in the rule is itself a row first: the mode-switch skip, no authentication is no header, the marker is a value, the probed pair is kept, the installer's merge asks the same question);
Q183 (the flip carries only a password that already went to the parent's host, a password value changes only when typed, every `_shared` marker has a reader and a clearer, a row must REACH the skip it
names, and the second pass EXECUTES `tests/probe/credential_probe.py`).
**Enforced at.** `jen/services/credentials.py` (`resolve`, `move_refusal`, `materialize`); `jen/config.py` (`apply`, `derive_kea_servers`, `_write_parser`); `jen/services/kea.py` (`_endpoint_for` reads only resolved fields; `tests/test_credential_transport.py` compares the two). A saved password's FIRST address is a move too (`move_refusal`: a password that had no address and is given one needs to be typed). Exception (Q182, Q183): a switch of the connection mode exempts ONLY an endpoint whose address is DERIVED (its url key absent: `Endpoint.url_own` False) from a parent whose host did not change AND whose password already went to that host (it had an address there before: a password typed for another host whose address was removed is given a FIRST address by the flip, and is refused) - an address of the daemon's own, or a Control Agent on a new host, is judged as any move; a third shape (c) refuses an own password VALUE that changed, or is new, without being typed for that endpoint (a `mutate` that copies a value in); and every exemption in the rule is a matrix row that uses it for a different purpose (RELEASE_AUDIT step (n)). The conversion copies the parent's USER with the password and marks the file only when nothing is pending (a restored legacy file is converted, not merely marked); a legacy present-blank `api6_pass` / `api_d2_pass` is "inherit" in a file without the marker. The marker is a VALUE: `credentials.model_marker` is absent / explicit / invalid, and an invalid one converts nothing and shows in Doctor and Health as `credential-model-invalid`. The direct-socket routes write the pair that answered the probe as the endpoint's own when the resolver would withhold it at the new address, take their defaults from `resolve` (`_daemon_creds`), type only the endpoint they repoint, and handle a failed write of Jen's settings like a refusal. The installer's merge (`tools/config_merge.py`) runs the same `move_refusal`. The writer's `typed` set is a human's act in this request or the one-time conversion; a route never derives it from hosts, DNS or history (`tests/test_credentials.py::TestTypedIsAHumansAct`, through `tests/typed_claims.py`, refuses a `typed=` that is not a set display of string literals, `set()`, `None`, a conditional whose test is a boolean over `request.form.get/getlist` values and constants only, or a name bound exactly once to one of those and used for nothing else - no read of `extensions`, no other call, f-string, comprehension, walrus, lambda, `getattr`, `partial` or aliased writer; eight named functions are dynamic by nature and each may do ONE reviewed extra thing, listed in `tests/typed_claims.py` DYNAMIC and asserted by the test). The checker's reach layer is syntactic reach - the ancestors of the call inside the innermost function, a smell detector for a claim moved under a test the request does not decide; the guarantee is the shape rule, and an unconditional literal claim is accepted by design. A dhcp4 removal that would flip Jen to Control Agent mode needs a Control Agent address to flip to (none saved, or the saved one is the socket's own, and no other server keeps direct mode: the form asks for it and identifies it as a Control Agent before the socket goes; a SAVED address is identified the same way before it is restored, because a saved address that only differs as text from the socket is no proof of a Control Agent), the Control Agent's pair is saved as it WAS - a value, a blank or ABSENT - and a restore puts every half back as it was, and the dependant keep writes a user only beside a password of its own. The "Remove socket" forms therefore carry a password field, a No password box and - when the Control Agent's own pair was saved beside its address at setup (`direct_prev_api_user` / `direct_prev_api_pass`) - a "restore the saved pair" box; the route types the endpoint it repoints only when one of the three was used, the daemons a switch-back re-derives are never typed there (the writer refuses one whose saved password would reach a new place, and the page says to type it under Settings -> Kea first), and a daemon removal in Control Agent mode removes the daemon's own user, password and marker, which were the socket's; and a URL with a backslash, a control, zero-width or no-break space character names no place, and `a.` (the absolute name) is not `a` (`auth._endpoint_parts` / `valid_api_url` / `_plain_host`), because `urlsplit` and `requests` read them differently. `preflight_identity_change` asks it too (with the route's typed set), so a route that acts on the Kea host first is refused before the host is touched; the switch-back types the daemons it re-derives. A request for an endpoint
with no authentication carries no Authorization header and no netrc lookup (`kea._NO_AUTH`). An unreadable settings table is not an absent row: the conversion waits for the next start (`credentials.beta11_flag`). The two
greps `fallback=primary_pass` and `or server.get("api_pass"` over `jen/` find nothing, and `tests/test_credentials.py` says so.
**Tests.**
- `tests/test_credentials.py::TestResolve`
- `tests/test_credentials.py::TestTheConsumersAreOnTheResolver`
- `tests/test_credentials.py::TestEndpointForSendsNothingWithoutACredential`
- `tests/test_credentials.py::TestMaterialize`
- `tests/test_credentials.py::TestTheMarkerLivesInTheFileItDescribes`
- `tests/test_credentials.py::TestTheThreeReadingsForEveryField`
- `tests/test_credentials.py::TestAFirstAddressIsAMove`
- `tests/test_credentials.py::TestNothingDownstreamDecides`
- `tests/test_credentials.py::TestTheUserFollowsAnOwnPassword`
- `tests/test_credentials.py::TestAModeSwitchRepointsTheDaemonsWholesale`
- `tests/test_credentials.py::TestAnUnreadableSettingsTableIsNotAnAbsentRow`
- `tests/test_credentials.py::TestUrlOwn`
- `tests/test_credentials.py::TestNoAuthenticationIsNoUser`
- `tests/test_credentials.py::TestTheMarkerIsAValue`
- `tests/test_credentials.py::TestTheBridgeKeepsBeta11sBlankAsAnAnswer`
- `tests/test_direct_socket_credentials.py::TestTheRemoveFormInfersNothing`
- `tests/test_credentials.py::TestTypedIsAHumansAct`
- `tests/test_same_endpoint.py::TestAUrlTheTwoParsersReadDifferentlyNamesNoPlace`
- `tests/test_credentials.py::TestEverySharedMarkerHasAReaderAndAClearer`
- `tests/test_credential_destinations.py::TestARetypedPasswordIsNoLongerASharedCopy`
- `tests/test_credential_destinations.py::test_the_row_a_continue_names_reaches_that_continue`
- `tests/test_credential_destinations.py::test_every_hit_names_the_row_its_continue_cites`
- `tests/test_credential_transport.py::test_the_same_with_a_primary_that_has_no_password`
- `tests/test_setup_wizard.py::TestEnableV6AnswersWithTextForAFailedWrite`
- `tests/test_credential_probe.py::test_the_scenario_observes_what_the_rule_says`
- `tests/test_direct_socket_credentials.py::TestSwitchingBackByNameIsAskedBeforeTheKeaHostIsTouched`
- `tests/test_credential_destinations.py::test_the_preflight_asks_the_move_question_before_the_kea_host_is_touched`
- `tests/test_credentials.py::TestALegacyBlankIsInherit`
- `tests/test_credentials.py::TestTheKea6DatabaseIsAnEndpoint`
- `tests/test_credential_transport.py::TestNoAuthenticationOnTheSameHostSendsNoHeader`
- `tests/test_credential_destinations.py::test_every_continue_in_move_refusal_names_the_row_that_uses_it`
- `tests/test_credential_destinations.py::TestTheCopyButtonActsOnlyOnACopy`
- `tests/test_direct_socket_credentials.py::TestTheProbedPairIsTheEndpointsOwn`
- `tests/test_direct_socket_credentials.py::TestDaemonCredsIsTheResolversAnswer`
- `tests/test_direct_socket_credentials.py::TestARemovedSocketLeavesTheCredentialsAndTheNextAddressIsAMove`
- `tests/test_direct_socket_lock.py::TestAFailedWriteOfJensSettingsIsHandledLikeARefusal`
- `tests/test_config_merge.py::TestTheMergeAsksTheWritersQuestion`
- `tests/test_config_doctor.py::TestTheCredentialModelMarkerAndTheBlankKea6Database`
- `tests/test_credential_transport.py::test_the_transport_posts_exactly_what_resolve_says`
- `tests/test_credential_transport.py::TestTheRowsTheReviewNamed`
- `tests/test_setup_wizard_stepup.py::TestTheIpv6StepCanSayNoAuthentication`
- `tests/test_credentials.py::TestAnIpv6LiteralDatabaseHost`
- `tests/test_credential_destinations.py::TestADirectSocketKeepsWhatWorkedWhenTheHostChangesSpelling`
- `tests/test_credential_destinations.py::TestTheFormsCanSayNoPassword`
- `tests/test_credential_destinations.py::TestTheWizardsFirstStepDoesNotSendASavedPasswordToANewHost`
- `tests/test_credential_destinations.py::test_the_row`
- `tests/test_credential_destinations.py::TestTheSevenFormsAreHeldByTheWriterWhoeverPosts`
- `tests/test_setup_wizard.py::TestEnableV6`
- `tests/test_setup_wizard_stepup.py::TestTheWizardAsksForTheConfirmationItNeeds`
- `tests/test_direct_socket_credentials.py::TestARemovalNeverLeavesJenPointingAtTheSocketItRemoved`
- `tests/test_direct_socket_credentials.py::TestARestorePutsBackAbsenceAndTheKeepNeedsAnOwnPassword`

### CRED-005 - A URL never carries a password
**Rule.** (Q190.) The credential rule's fields (`api_user`, `api_pass` and their per-daemon twins, resolved by `credentials.resolve`) are the ONLY place a Kea password lives. `auth.valid_api_url` refuses an address
with user-info (`https://user:password@host:8004`, `https://user@host`), the forms say so (`auth.userinfo_sentence`), and the same function is the one definition at every form and in the wizard. An address
that already carries user-info in jen.config is legacy input: `AppConfig.apply` logs ONE warning per section and key (never the value), Health's "Every endpoint has a credential" row names it and says to move
it to the user and password fields, and Jen keeps dialing it as written (the credential rule is not touched). Every sentence that shows an address goes through `auth.shown_url` (LEAK-001). What LEAVES the box carries no user-info at all (Q221): every member of the support bundle is written by `build_bundle`'s `put`, which removes the user-info of every address in whatever it is given (Q222, AG2: `README.txt` and `logs/README.txt` were made by no pass), and the members that carry structure go through a stricter pass first (`_json`, `redact_ini_text`, `scrub_log_text`), which removes the user-info of every address - a value by `secret_keys.without_userinfo` (split at the authority's last `@`, so a password with a quote, a space or an `@` in it goes too), text by `secret_keys.scrub_urls` - and the compare's sentence prints a leaf the same way. A secret-named INI key is masked BY NAME and its value is never consulted (Q222, AG1: a password that began with `/` was taken for a path and exported in clear; the name rule already keeps every path-naming key).
**Established.** Q190 (beta.20's review: `valid_api_url` accepted user-info and Rotate's probe-failure flash, the connection form's audit row and the authoring flash printed the address as typed). Q221 (AE7: the bundle exported a legacy `api_url` in the clear beside a masked `api_pass`, and its own test asserted the address passed through; AE12). Q222 (AG1: a secret whose value began with a path separator was written to `config.ini.redacted` in clear, in 5.70.0 too; AG2: two members outside every pass; AG11: a dict key and an object the encoder printed). Q223 (AH7: a string under a secret-named key is masked in `_scrubbed`, the pass every member goes through, whoever made the member; AH13: the INI masker reads a key as written, so a camelCase name is a secret name; AH14: a member's name is a plain relative path). Q227 (AM23: a webhook or ntfy address typed with `user:password@` in it was stored and printed - the save refuses it with `auth.userinfo_sentence`, before any secret is kept).
**Enforced at.** `auth.valid_api_url` / `userinfo_sentence` / `shown_url` / `scrub_urls` / `urls_with_userinfo`; `config._warn_userinfo_urls`; `health._endpoint_credentials`. `secret_keys.scrub_urls` / `without_userinfo` (the one definition; `auth`'s names delegate); `support_bundle._json` / `_scrubbed` / `redact_ini_text` / `scrub_log_line`; `kea_api_config._leaf`. `support_bundle.build_bundle`'s `put` (the choke point); `readme_text` (notes through `scrub_log_line`, cut at `NOTE_MAX_CHARS`). `auth.userinfo_sentence` in `save_alert_channel` (Q227). `auth.plain_address` in the Alerts page's `_shown` (Q228, AN1: the rule at the DISPLAY - a stored address with user-info, a query or a fragment is withheld from the page, kept as stored and said to be) and `auth.http_address` in `_address_refusal` (Q228, AN6: a typed address is an http(s) URL with a host - `u:p@host/path` has no authority for `userinfo_sentence` to read).
**Tests.**
- `tests/test_url_never_carries_a_password.py::TestValidApiUrl`
- `tests/test_url_never_carries_a_password.py::TestLegacyUrls`
- `tests/test_kea_tls_rotation.py::TestALegacyUrlWithAPasswordNeverReachesText`
- `tests/test_direct_socket_lock.py::TestALegacyUrlWithAPasswordNeverReachesTheRecoveryLines`
- `tests/test_invariant_sweeps.py::TestS14AnAddressIsShownByOneHelper`
- `tests/test_a_rollback_puts_the_file_back_too.py::TestTheBundlesChokePointMasksByName`
- `tests/test_an_exported_address_carries_no_password.py::TestTheOneDefinition`
- `tests/test_the_readiness_sentence_is_masked.py::TestTheSentence`
- `tests/test_the_readiness_sentence_is_masked.py::TestASentenceAnEarlierReleaseStored`
- `tests/test_the_readiness_sentence_is_masked.py::TestTheProbeMarksItsSentence`
- `tests/test_an_exported_address_carries_no_password.py::TestNoMemberOfTheBundleCarriesAPassword`
- `tests/test_an_exported_address_carries_no_password.py::TestTheComparesSentence`
- `tests/test_a_secret_leaves_the_box_masked.py::TestASecretIsMaskedByNameAlone`
- `tests/test_a_secret_leaves_the_box_masked.py::TestEveryMemberIsWrittenThroughOnePass`
- `tests/test_a_secret_leaves_the_box_masked.py::TestWhatTheEncoderAddsIsScrubbed`
- `tests/test_a_page_carries_only_what_it_names.py::TestAChannelUrlNeverCarriesAPassword`
- `tests/test_a_secret_stays_with_its_destination.py::TestThePageWithholdsAnAddressThatIsNotPlain`
- `tests/test_a_secret_stays_with_its_destination.py::TestATypedAddressIsAnHttpUrl`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestAnAddressJenCanDial`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestTheIssuerIsAskedWhatEveryAddressIs`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestTheSmtpHostIsAnAddressToo`
- `tests/test_a_secret_goes_only_where_it_was_typed.py::TestASecretIsMaskedWhereverItSits`

### REMOTE-001 - A TLS or socket operation is one transaction: local state first, every step proved, the restored endpoint answers, every unproved state durable, every target from the configuration, every record the host's own
**Rule.** (Final form, Q188; the target set and the record added by Q189.) A direct-socket or CA operation changes a Kea host and then Jen's own state. It is ONE transaction:
1. **Jen's own recovery state is committed before the host is touched.** The https setup writes `.prev` (a copy of the live pair: what the host has) and `.staged` (what it is about to be given) before
   `install_tls`; the rotation stages the new CA and client pair beside the live files. A copy Jen cannot keep stops the operation with nothing changed. A stale `.prev` from an older operation is never
   the rollback source. **A refusal changes nothing, and the cleanup of a failed run is scoped to what the run committed (Q198).** A failed rotation retires the `.prev` and the stale marker of a target
   only when THIS run wrote that target's record (`commit_issued` succeeded, or its own rollback re-wrote it); a target the run never attempted - the one after the name that was refused, the one a refusal
   at the inventory, the storage proof or the external probe never reached - keeps both, because its `.prev` can be the only copy of what its host holds. `record_state` says so: a live copy the stale
   marker calls not the host's is `jen-stale` (still a rotation target, and `host_material` answers its `.prev`). **Stale is a fact about the daemon (Q198):** a record whose server is CONFIGURED but not an
   https endpoint now is PARKED - its daemon may still present the certificate, so Jen keeps it, watches its expiry in Health, names it, never forgets it while the socket exists, and it is the daemon's again
   when the server is switched back; `stale` is only a record for a server that is not configured at all. A socket that references Jen's files with no record of them is `remote-unknown`, never `tls-local-stale`.
2. **Every step after the first remote change either proves itself or the operation stops and compensates.** The promotion of the staged pair to live is one: when it fails the previous material is
   reinstalled, the existing socket is probed, `.prev` is kept and the socket change never starts. A completed setup is reported only when the certificate the socket PRESENTS is the one Jen holds. The
   rotation promotes the staged CA last, inside one exception boundary, after Jen's TLS settings are saved; a failure rolls EVERY attempted target back to a CA-A certificate, restarts and probes it, and
   discards the staging in a `finally`. A transport exception from the channel (`socket.timeout`, `EOFError`, `SSHException`) is a failed answer from `install_tls` / `service_action`, never an escape.
3. **The compensation is a SNAPSHOT, not an inverse.** The daemon's whole `control-sockets` list is taken from the very read the change is planned on and the only compensation is restoring it; the TLS
   material the change replaced goes back BEFORE the restart the compensation makes. Jen manages one API socket: a daemon with more than one is refused before anything is sent, and a removal removes only
   the entry it names. An unreadable daemon config refuses an https change before any file is replaced (an unavailable observation never reads as safe).
4. **"Undone" means: config restored, material restored (both halves), daemon restarted, and the endpoint Jen dials ANSWERS as the right daemon with its recorded credentials and TLS context.** A
   file that already matched, a plan that never read the config, a restore that fails, a certificate whose Jen-side copy could not follow, or an endpoint that does not answer is the partial state, said,
   with the by-hand step. Recovery text, audit rows and log lines name a socket by type, address and port (`describe_socket`) and never print its entry (LEAK-001's family).
5. **What cannot be proved is a durable incident, written under a lock.** Twelve categories (`remote-unknown`, `restored-restart-unverified`, `restart-failed`, `tls-not-restored`, `tls-local-stale`,
   `restored-endpoint-unreachable`, `probe-pending`, `aborted`, from Q199 `tls-superseded` and `record-forgotten`, and from Q201 `rotation-pending` - a rotation's bookkeeping written BEFORE its first remote change and finished from Jen's files, and from Q203 `config-restart-failed` - a config Jen wrote, a restored revision or an import, whose daemon did not restart), shown on Servers and in Health until a verified recovery of THAT server and service (a probe that got its answer; a removal clears only the
   `probe-pending` note of the socket it removed) or a superadmin's acknowledgment. The incident note is one settings row read-modify-written as a `SELECT ... FOR UPDATE` transaction
   (`kea_changeset._with_attention`), so two workers lose neither; a write that did not happen is never reported as done; an unreadable note is Health "unknown", not "ok"; the soft cap never evicts a
   recovery incident (the hard ceiling keeps the newest 200). An incident never carries a socket entry, a key or a credential.
6b. **A certificate's names carry their ROLES in their order; a recovery judges the record GROUP; a rotation's bookkeeping is written before its first remote change (Q201).** `issue_server_cert` writes the SANs as `[bind address, SSH host]` (de-duplicated when equal) and DER keeps the order: `_certificate_roles` reads the FIRST name as the address the daemon serves and the LAST as the machine the helper installed it on (one name is both), and `ssh_host_refusal` / `_destination_refusal` / `_pair_is_for_another_machine` each compare their role with their own configured name - a name that matches the OTHER role proves nothing. A damaged-CA recovery judges the record GROUP by `host_material`'s rule (`_group_certificate`: the live certificate when it loads and no stale marker says otherwise, the `.prev` one when stale-marked or when the live one is absent or unreadable, never `.staged`) and REFUSES a group that has files and no certificate (`record_group_refusal`); only a record with no files at all keeps the override, by design. Before the first remote change a rotation writes ONE `rotation-pending` note per record it does not rotate (every parked record, orphan group and forgotten record), read back - a note that cannot be stored refuses the rotation before staging; after the commit each is finished from the files (`group_verdict`, one judgment for a parked live pair and an orphan alike; `reconcile_rotation_pending`), one that cannot be finished stays pending and is said, Health only names it and the next Rotate (or Forget stale records) finishes it, and a rotation that does not commit clears what it wrote. The setup counts a PARKED twin as a second owner of the daemon (`other_record_on_same_daemon`, Q202 AR4: the SAME function the rotation asks of every target) and asks the destination question of its own record before it stages anything. A scoped IPv6 literal is not an SSH host (a certificate cannot carry the scope) and a scope is folded away when addresses are compared.
6a. **The SSH host is the mutation target; a record is the daemon's only when the name the helper will reach matches the name the certificate was issued for, ON ITS OWN (Q200).** `kea_tls._destination_refusal` compares BY ROLE and both must hold: the configured `ssh_host` is the certificate's SSH-role name (`ssh_host_refusal`; the LAST SAN, Q201) AND the URL's host is its bind-role name (the FIRST SAN) - a URL match proves nothing about the machine the helper logs into and modifies. The wall holds in a damaged-CA RECOVERY too (`record_destination_refusal` runs before the override that turns a damaged-CA `none`/`refuse` state into a target). A record that fails either is `refuse` BEFORE staging (nothing installed anywhere, the record kept, Health names it), and the paths that put a saved pair back on a host (`_reinstall_live_material`, `_put_tls_back`) refuse a pair whose certificate does not name that host's SSH host (the second wall). A forget on the operator's word stores and reads back its `record-forgotten` fact BEFORE it deletes (a store that returns False deletes nothing; a failed deletion updates the fact to 'incomplete'; Health names a forget that did not finish); an orphan group is judged by the certificate it holds (`group_verdict`: the CA just replaced -> `tls-superseded`; none that can say -> `remote-unknown`, never silence).
6c. **A pending note belongs to its generation; a certificate that names nothing proves nothing; the URL is judged as the TLS stack judges it; one daemon is one target, parked records included (Q202).** `record_attention` REFUSES to refresh a `rotation-pending` note written under another CA fingerprint (the dedupe key is where the earlier generation's note was overwritten), and a rotation reconciles an earlier note BEFORE it starts and refuses - changing nothing - when it cannot; its failure path clears only the notes it wrote. A Jen-signed certificate with no DNS or IP name (no SAN extension, one with only an e-mail or URI name, one that does not parse) is REFUSED wherever a role is judged - `record_state` (both branches), the setup's own-record check and the put-back: the absence of evidence is never evidence. The URL half of the destination check passes when ANY name the certificate carries matches the address Jen dials (what a TLS client does); the SSH half stays all of its own, the LAST name. `rotation_inventory` asks `other_record_on_same_daemon` of every target over the records that are not targets - a parked twin refuses the rotation, with the sentence the setup would give. Jen's own bookkeeping (`rotation-pending`) is never cleared by an ACKNOWLEDGMENT (a verified setup of that server, the removal of its socket, and the reconcile still end it). The dependency set and the reconcile read the incident store STRICT: a store that cannot be read refuses the rotation, it never reads as 'nothing is pending'. `issue_server_cert` asks `_is_ip_literal` of the bind itself. Q203 (AS3, AS4): a second record of the same daemon counts in EVERY state but `none` (an `external` pair - one an administrator's CA issued - holds files at the fixed remote paths too), and a certificate's names are its non-empty DNS names and its IP ADDRESSES only: an empty DNS name is no name and an IP network is a range, so a certificate whose only SAN is one reads as naming nothing, with AR2's sentence.
6d. **A restored config revision whose daemon did not restart is a durable fact, and a restore asks for what its siblings ask for (Q203).** `config_history_restore` is a superadmin's with a recent password (the unmasked download of the same revision asks for it), passes the `tls_paths` its config references (`kea_authoring.referenced_tls_paths`) to the test and the apply so the material-before-reference preflight runs, and records a `config-restart-failed` incident for (server, service) when the restart fails - shown on Servers, carried by Health's 'direct-socket changes are proved' row as a stopped daemon, persisted in `changeset_attention` (which a restart of Jen reads and a settings export carries), and ended by the next restart of that daemon that works (a restore, or the Servers restart) or a superadmin's acknowledgment.
6. **A daemon an operation leaves behind is a durable incident, and a record is the GROUP of its files (Q199).** A server that is configured but not dialed over https (PARKED) whose daemon still runs
   its https socket is on the CA a successful rotation just replaced: the rotation records `tls-superseded` (Servers, Health, the page; ended by a later setup that replaces or proves the certificate, or by
   the socket's removal), and a record forgotten on the operator's word leaves `record-forgotten` - no daemon is silently left unwatched. A cleanup reports success only after the files are gone
   (`discard_local_record` returns `removed`/`absent`/`failed` after re-checking every path; `forgotten` only when `failed` is empty); a routine save that drops a removed server's records names them in the flash
   and the audit row; discovery enumerates every recognized record file and groups them by `<n>-<service>`, so an orphan (a key without its certificate) is shown and forgettable and an unrecognized name is
   never touched; and a record carries its DESTINATION (`record_state` compares the certificate's SANs with the configured SSH host and address under `same_host`: a record kept under a server number now pointed
   at a different daemon refuses the rotation and is kept). **A multi-host operation enumerates its targets from the CONFIGURATION (every endpoint Jen dials) and refuses when its record of any one of them is missing or unreadable (Q189).** The rotation's targets are
   `kea_tls.rotation_inventory`: every https endpoint of every configured server, each with a certificate and key that load, are a pair and were issued by Jen's live CA - a missing, malformed or mismatched
   record, or a copies directory that cannot be listed, is a REFUSAL before the staging; an unlistable inventory is a refusal, never an empty set. The endpoints are read from the CONFIGURED address
   (`kea.configured_url`), never from the transport's answer - an endpoint whose password the resolver withheld still exists and still runs Jen's material, so it blocks the rotation instead of dropping out of it.
   A success is proved against the same set (the endpoints that answered with the new identity are the endpoints planned).
10. **Whether an endpoint depends on Jen's CA is a fact about CERTIFICATES, decided per endpoint - never from a path string and never for all endpoints at once (Q190).** `record_state` is asked FIRST: a
   copy issued by Jen's live CA is a target whatever the trust path says (its daemon presents Jen's material; rotating Jen's identity without it cuts Jen off); a copy issued by another CA is the
   administrator's, named and left alone; one issued by an earlier Jen CA is a refusal. Only an endpoint with NO copy at all asks the trust path - as the tiebreak, by identity (`kea_tls.trust_bundle`:
   every certificate of the bundle at `[kea] api_ca` compared by DER with Jen's live CA): Jen's CA only -> a refusal (it verifies this endpoint against its own CA and holds no record); Jen's CA AND another
   -> a refusal (the bundle does not say which - ambiguity is a refusal); another CA only -> the administrator's; no bundle -> the administrator's when Jen verifies against the system's CAs and a REFUSAL when
   Jen verifies nothing (it looks at no certificate, so it cannot tell); unreadable -> a refusal. Rotate rewrites `api_ca` only when it IS Jen's own file (`trust_kind() == "jens-file"`); an alias follows the file
   and is left as the operator wrote it (the flash says so); a COPY of Jen's CA, or a bundle that holds it, cannot be rewritten and would leave Jen holding the old CA, so a rotation with a Jen-issued target and
   either of them is a REFUSAL before anything is staged, naming the path. `tests/test_invariant_sweeps.py` S13 refuses any other comparison of `KEA_API_CA` (or the config key `api_ca`) with a path. The https setup
   gate passes only Jen's own file, an alias or a copy (never a bundle, an administrator's CA or an unreadable file), and its writer fills in a MISSING `api_ca` / client certificate instead of comparing paths.
   **Jen's identity to a daemon is its CA bundle AND its client pair (Q191).** A daemon with `cert-required` checks both, so every configured input to that identity is judged by certificate, per shape, before
   the first remote change, and a shape the rotation cannot carry (a copy) is a refusal. `kea_tls.client_kind()` is the ONE definition of the configured pair (`none` / `jens-file` / `alias` / `copy` / `other` /
   `unreadable`, by realpath and DER - S13 refuses any other comparison of `KEA_API_CLIENT_CERT` / `_KEY` or their config keys): the rotation asks it after the bundle and before staging, and with a Jen-issued
   target a `copy`, an `other` (the dial never worked) and an `unreadable` pair are a REFUSAL naming the path; an `alias` follows the replaced file; the https setup gate refuses the same three; the connection
   form refuses a `copy` (an operator's own PKI stays allowed).
   **An identity is replaced only after it has been proved, with the replacement, against every endpoint it is presented to; a damaged identity file is a recovery condition surfaced in Health and refused by
   every ordinary action, never evidence that the identity never existed; a pair is a pair only when the key is the certificate's (Q192).** (1) The rotation stages the new CA and client pair and, BEFORE the
   install loop, probes every external https endpoint (`rotation_inventory(...).external_endpoints`) with the configured bundle twice - with the LIVE client pair (the baseline: unreachable regardless is a
   refusal) and with the STAGED one - and refuses one that answers the first and refuses the second: its trust anchor for client certificates is Jen's current CA, and promoting CA-B would lock Jen out of it.
   "Prepare only" keeps `.next` (the keys private, the fingerprint shown, `PREPARE_KEA_CA` audited) for the operator to add to that daemon beside the current CA, a later Rotate reuses a consistent `.next`
   (an incomplete or inconsistent one is discarded and said), and a rotation that fails keeps a PREPARED one but discards one it staged itself. (2) `kea_tls.ca_state()` is the ONE definition of Jen's CA
   (`none` / `ok` / `damaged` with why; `ca_present` is deleted - sweep S15): `none` is the uninitialized world ONLY (no CA files, no client pair, no `.prev`, no `.next`, no `kea-servers` directory at all, nothing
   unlistable - T7); the same absence beside any of that is `damaged`, as is a certificate that parses but whose public key is unusable (it must never raise). `ensure_ca` creates only in `none` and raises
   `CaDamaged` otherwise, `issue_server_cert` / `issue_client_cert` raise it instead of signing, `_material` (the install payload) is built only from an ok CA, the https setup refuses a damaged CA before anything
   is CHANGED on a host, Health fails, and Rotate replaces a damaged CA only with an explicit acknowledgment that a server which fails part-way cannot be put back (the rollback records `tls-not-restored`; a recovery
   judges the CA bundle by PATH - Jen's file or a link replaced, anything else a copy - because its own certificate cannot be compared, and the live client pair without its issuer).
   A rotation also refuses before staging when a live identity file is a directory or a link it cannot replace (`promotion_blockers`). (3) `kea_tls.client_state()` is the ONE definition of Jen's client pair
   (SPKI, the live issuer, `clientAuth`, validity; `none` / `ok` / `expiring` / `damaged`): `issue_client_cert` re-issues a damaged pair from an ok CA (the old pair kept as `.prev`) and the setup that calls it
   says so. **The recovery's sentences (Q193).** Every sentence on the recovery path says what HAPPENED and names an action the damaged gate does not itself refuse: a failed acknowledged recovery (the CA
   was damaged before staging, no promotion ran) counts and names the daemons not re-issued, says Jen's CA is still damaged and that the action is to Rotate again with the acknowledgment - never "a
   promotion failed", never ".prev", never "set it up again" (the https setup is refused while the CA is damaged); Health, the page, Rotate's refusal, the setup's refusal and Prepare carry the SAME two
   actions (`kea_tls.DAMAGED_CA_ADVICE`: restore from a backup, or the acknowledged Rotate); Prepare works while the CA is damaged (it mints a fresh CA and reads nothing live); in a recovery an endpoint
   Jen verifies against its OWN CA file is a target whatever record it holds, and an unlistable copies directory is not a refusal while it can be WRITTEN (the read of the old copies is waived, never the write of the new ones: a host that took a pair Jen cannot record is cut off); a recovery that fails at ANY step - the promotion included - is judged by the CA now (as damaged as it was) and says what each daemon is: cut off by the replacement CA's pair (an incident with its own fixed sentence), unknown, or not changed; a sentence about a damaged CA offers the action that works (`_reissue_action`), never the setup; a refused first install is `remote-unknown` (the host's material is
   unknown), `tls-not-restored` only for a host KNOWN to hold the staged pair. (4) `tests/test_kea_tls_worlds.py` generates a world per (file, state) over every file the module reads, with T6 (no ordinary action replaces a damaged identity file) and T7, and a test lists the
   module's path functions, suffixes, configured inputs and reading functions so a new one is a new row. **A CA is healthy only when it is a certificate-signing authority (Q194).** `kea_tls.ca_identity`
   is the ONE judgment of CA material - the live, the prepared and the staged pair: both files load, the key is the certificate's, the certificate is inside its validity window now, `BasicConstraints`
   says `ca=True`, a `KeyUsage` - when there is one (RFC 5280: none means unrestricted, which is what an operator's `openssl req -x509` CA often has) - has `keyCertSign`, issuer equals subject, the self-signature verifies with its own public key, and the key is EC or RSA; a certificate that cannot be READ (a duplicated extension: `DuplicateExtension` is not a `ValueError`) is damaged, never an exception, and a self-signature Jen cannot verify (SHA-1) says that instead of "does not verify". `ca_state`, `_load_ca`, `ensure_ca`,
   `ca_consistent` (the failure paths' "the CA is still damaged"), `prepared_rotation`, the staged-set check before the first install and Health all ask it; an existing CA that fails it is DAMAGED -
   never absent, never replaced by an ordinary action - and an invalid prepared CA is refused, discarded by the writer with the reason, and never installed on a host. Q192's states were syntactic
   (absent, malformed, mismatched ...) and `ok` meant "a pair": a `ca=False` certificate, an expired one and a tampered self-signature were all `ok`. **A preflight that guards a remote change proves by
   doing the thing it guards (Q194).** `kea_tls.copies_dir_writable` CREATES the certificate-record directory (0700) and writes and removes a UNIQUELY named probe inside it (leftover probes are cleaned) - Q193's version inferred that a
   missing directory is writable and was asked only when LISTING raised - and it runs on every path that will need it: every rotation's inventory (recovery or not), the https setup before Jen creates
   a CA or a client pair of its own, and the recovery once more immediately before its first install (`HostRecordLost` stays the backstop). The PREFLIGHTS pass `keep=False` and leave the directory as they
   found it - a refusal changes nothing, and an EMPTY record directory in the uninitialized world would read as evidence that a CA existed; only the check immediately before a write keeps what it made. Read-only callers (the page, Health, the end-of-rotation comparison) pass `prove_storage=False`: a read
   creates nothing. **In a recovery an external endpoint is proved against the REPLACEMENT identity (Q195).** The live client pair fails beside an external that trusts the damaged CA BECAUSE that CA can no
   longer vouch (expired, not a CA, not yet valid), so Q192's "an endpoint that does not answer the live pair is unreachable regardless" does not hold in a recovery: when the live pair is REJECTED BY
   CERTIFICATE (a certificate alert, a named client certificate, or the connection CLOSED in the handshake - how a TLS 1.3 server says it: 88-95 percent of real rejections against an OpenSSL server were
   `EOF occurred in violation of protocol` / `Remote end closed connection`, executed - and not a timeout, a refusal, a name that does not resolve, or Jen failing to verify the daemon) the staged pair is tried: accepted is not a refusal; rejected too is "Prepare the
   new CA, install its certificate on that endpoint, then rotate again"; a transport fault keeps its sentence. A healthy rotation is unchanged. The fake daemon rejects an anchor OpenSSL would reject
   (`Lab.accepts_client`, `_anchor_usable`, pinned to the OpenSSL table that was executed: a self-signature is not checked, an issuer that is not the subject is rejected). **The failure of a rotation says the CA's state NOW (Q195):** a CA that became unusable without a promotion says `ca_state`'s why and the acknowledged Rotate
   (T2 pins the state, not a phrase); a probe file is Jen's only by its exact name (`kea_tls.PROBE_NAME`) - the cleanup removes only a LEFTOVER of it (older than a minute, never a probe being written right now) and never an operator's file.
   **A CA is healthy when the REAL verifier accepts what Jen issues from it, for both purposes (Q196).** `ca_identity` keeps its structural checks (they give the `why` a person recognizes) and ends with
   `ca_verifier_rejection`: a throwaway server leaf and a throwaway client leaf are issued from the CA IN MEMORY (never written) and verified with `cryptography.x509.verification` - the verifier's own
   message is the `why` - so an Extended Key Usage that leaves out a purpose, a name constraint that excludes every name, a path length, a weak algorithm, or the next property a review names is caught
   by the same line. The web-PKI profile is relaxed only where RFC 5280 allows and the daemon's OpenSSL accepts (an absent KeyUsage, `policyConstraints`, `inhibitAnyPolicy`, and the CRITICALITY - never the
   meaning - of BasicConstraints, the Extended Key Usage and certificatePolicies: an EKU is still enforced as a PURPOSE through its validator) and the throwaway leaf is valid at the instant it is
   verified whatever `_now` says. What the library offers no switch for stays STRICTER than OpenSSL and is pinned (a leading-dot or directoryName name constraint, a key that is not P-256/384/521 or
   RSA of 2048 bits or more). **The REAL leaf is verified too (Q196, second pass):** the oracle's probe leaf has a DNS name, Jen's server leaf has the bind IP, so `issue_server_cert` and
   `issue_client_cert` verify the leaf they ACTUALLY issue - real SANs, the client profile relaxed for a leaf with no SAN - before returning it (`verify_issued`), and a CA that cannot sign for THIS server
   is refused before anything is installed; a leaf's AKI names the CA's actual SKI. Where the `openssl` CLI exists Health also asks `openssl verify`: evidence on the damaged row when Jen rejects and OpenSSL accepts (`openssl_second_opinion`, informational; an openssl that is
   broken or cannot run is no opinion). **Where the daemon's own library is on the box, it judges at the gate (Q197).** Q196 put the CLI in Health only ("a warning, never a refusal") and the gates asked the
   library alone, so a CA both real stacks reject was `ok` at the gate - an anyExtendedKeyUsage-only EKU (OpenSSL ignores it on a CA) and a self-issued root whose AuthorityKeyIdentifier keyid is not its own
   SubjectKeyIdentifier were the two the first pre-reviewer pass found and the handshake confirmed. Both are coded divergences and `damaged`, and `ca_identity` ends with `ca_gate_rejection`: the library's
   verdict first, then `openssl verify -purpose sslserver|sslclient -auth_level 2` over the same throwaway leaves; a CLI rejection is `damaged` with its own line, and a CLI that is absent, broken (exit
   127, a usage message, an exit code with no verdict), slow (the child AND its process group are killed at the timeout) or unreadable is NO opinion - never a rejection and never an acceptance. A verdict exists
   only on `verification failed`, `error N at D depth lookup` or `: OK`. The comparison with the CLI is with `ca_state`'s own verdict. **A healthy CA that cannot issue for THIS name is told so
   (Q197):** `verify_issued`'s refusal of a leaf's name is `NameRefused`, never `CaDamaged` - the setup, Rotate and the page say the CA is healthy, name the SAN that failed and ask for no acknowledgment; the
   form refuses an https direct host the verifier's DNSName parser rejects. **A record of an endpoint that is no longer https is stale, not valid, and no second owner of its daemon (Q197):** Health does not count it, Rotate ignores it, a removed
   socket drops it (`discard_local_record`), and a superadmin can forget the rest (local, audited). **One daemon is one record where the world is MADE (Q197):** an https setup is refused when another server
   record with the same SSH host already holds a Jen-issued certificate for the same service. **The staged rotation leaves no key copy (Q197):** the `.next` set is written without `.prev`. **One daemon is one rotation target (Q196).** Two targets with the same SSH host (`same_host`: exact,
   no DNS) and the same service are a refusal BEFORE staging; the route probes EVERY target once more with the staged identity after the last install and before the promotion, so each endpoint answers the
   FINAL material on its host (a failure there is the rollback).
   **(Q201) `rotation-pending`:** a rotation's note for every record it does not rotate is written and read back BEFORE the first remote change and carries the live CA's fingerprint; it is finished from the files after the commit, and a note whose CA never changed is simply dropped. Health only READS it; the next Rotate and Forget stale records finish it under the identity lock. **(Q202) A note is refreshed only under the fingerprint it was written with: a different generation is refused at `record_attention`, and a rotation that cannot finish an earlier generation's note does not start; `acknowledge_recovery` never clears one (a verified setup, the removal of the socket and the reconcile still do).**
11. **A stored incident Jen cannot recognize is kept (Q190).** Each entry of the recovery record has a shape (`kea_changeset.recognized_incident`: an attention incident has a known category, a service, a server
   id, a summary and a time; an outcome incident a `rolled_back`/`rollback_failed` status, a service and a time); `_incidents_of(strict=True)` raises `MalformedNote` naming the entry's INDEX, every writer
   refuses the whole note, `_incident_cleared` is False for an entry it cannot read (fail closed, in the lenient reader too), and the Servers banner says an incident Jen cannot read is on record.
12. **An invariant has no knob (Q190).** `Lab.check_invariants` ranges over the simulated host's daemons - T1 is judged by the certificate the HOST holds, T3 is relative (a daemon that answered Jen's live
   identity before a request answers after it, or an incident names it; one that did not is untouched), T4 looks for every configured secret including the password inside a configured address - and a test may
   not narrow it.
7. **Jen's record of what a host holds is the exact payload that host accepted, or "unknown" - never a copy made by the mechanism that failed (Q189).** `commit_issued` writes the pair the host was given
   as `.prev` and marks the live copy stale when its own write fails; when even that cannot be written (`HostRecordLost`) the route records `remote-unknown`, and `host_material` answers None - for an open
   `remote-unknown` or `tls-not-restored` incident, a `tls-local-stale` incident whose marker is missing, a record that cannot be read, or a pair that does not load. The fact is ALSO a file beside the pair
   (`.unknown`): an incident is acknowledged away by a person and resolved by a verified recovery, and neither makes the live copy the host's pair again - only an operation that gives the host a pair Jen then
   records (`commit_issued`, `promote_staged`, `restore_previous`) clears it, and an acknowledgment that cannot leave the marker is refused. A stale marker over a `.prev` pair that loads is the file layer
   KNOWING, and a transient failure to read the incident record does not destroy it. No re-assert installs a pair Jen does not know the host holds.
8. **A stored record of unresolved incidents that cannot be read is never written over (Q189).** `_incidents_of(strict=True)` admits three shapes (nothing; `{"incidents": [dicts]}`; the 5.65.x single note);
   anything else makes every writer refuse - unchanged, False - and a superadmin sets it aside (the raw value copied to its own settings row, the note cleared, the audit row carrying the length and the key).
9. **The pre-read is a call site (Q189).** `kea_host.read_config_versioned` answers a transport exception as a failed read; both routes refuse before they send anything.
**The invariants run after EVERY scenario (Q189, AE0).** `tests/test_kea_tls_rotation.py`'s `Lab.check_invariants()` runs in the fixture's teardown for every test in the file: T1 (Jen's record of each host's
pair is byte-equal to the pair the host holds, or None with an incident naming the server), T2 (the CA is a pair, or every target says it is not), T3 (every running daemon answers Jen's live CA and client
certificate, or an incident names it), T4 (nothing printed carries key material or the password), T5 (a refusal changes nothing); `TestTheInvariantsBite` breaks the product on purpose, once per invariant.
**Established.** Q186 (the snapshot, `describe_socket`), Q187 (the probe-failure branch, the TLS material, the persistent incident), Q188 (the transaction: local state first, the promotion, the rotation, the
endpoint that must answer, the locked incident store, the transport boundary), Q189 (the inventory, the host's record, the unreadable note, the pre-read, the invariants after every scenario), Q190 (who is on
Jen's CA by certificate identity, per endpoint; an invariant with no knob; an incident Jen cannot recognize is kept).
**Enforced at.** `kea_config_edit.control_sockets` / `restore_control_sockets` / `describe_socket`; `kea_tls.stage_issued` / `promote_staged` / `commit_issued` / `commit_rotation`;
`infrastructure._undo_remote_change` (the one compensation both direct-socket routes call), `_put_tls_back`, `_endpoint_answers`, `rotate_kea_ca`; `kea_changeset._with_attention`;
`user.update_global_setting`; `kea_host.install_tls` / `service_action` / `read_config_versioned` (the transport boundary); `kea_tls.rotation_inventory` / `record_state` / `commit_issued` /
`host_material` / `HostRecordLost`; `kea_tls.trust_bundle` / `trust_kind` / `trust_includes_jens_ca`; `kea_changeset._incidents_of(strict)` / `recognized_incident` / `_incident_cleared` / `set_aside_unreadable_note`.
**Tests.**
- `tests/test_kea_config_edit.py::TestControlSocketSnapshotAndRestore`
- `tests/test_direct_socket_lock.py::TestALateRefusalOnSetupPutsTheHostBack`
- `tests/test_direct_socket_lock.py::TestALateRefusalOnRemovalPutsTheSocketBack`
- `tests/test_direct_socket_lock.py::TestAFailedWriteOfJensSettingsIsHandledLikeARefusal`
- `tests/test_direct_socket_lock.py::TestAProbeThatFailsAfterAReplacementPutsTheWorkingSocketBack`
- `tests/test_direct_socket_lock.py::TestTheTlsMaterialIsPartOfTheSnapshot`
- `tests/test_direct_socket_lock.py::TestTheHttpsSetupCommitsJensStateFirstAndStopsAtTheFirstUnprovedStep`
- `tests/test_direct_socket_lock.py::TestAPartialTlsRestoreIsPartial`
- `tests/test_direct_socket_lock.py::TestUndoneMeansTheEndpointAnswered`
- `tests/test_direct_socket_lock.py::TestAnUnreadableConfigIsNotNoSocketUsesJensFiles`
- `tests/test_direct_socket_lock.py::TestTheChangeSetsTwoRollbackFailedStates`
- `tests/test_direct_socket_lock.py::TestANochangeRerunDoesNotReplaceFilesTheDaemonWillNotReload`
- `tests/test_kea_tls_rotation.py::TestAPromotionThatFailsPutsEveryTargetBack`
- `tests/test_kea_tls_rotation.py::TestATargetThatFailsAfterTheFirstIsRolledBackAndTheNextIsNeverTouched`
- `tests/test_kea_tls_rotation.py::TestARollbackThatCannotCompleteIsNamed`
- `tests/test_kea_tls_rotation.py::TestATransportExceptionNeverEscapes`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ188`
- `tests/test_kea_tls_rotation.py::TestAStaleCopyIsTheHostsPreviousPair`
- `tests/test_direct_socket_lock.py::test_an_http_success_proves_nothing_about_a_certificate`
- `tests/test_kea_tls_rotation.py::TestInventory`
- `tests/test_kea_tls_rotation.py::TestHostRecord`
- `tests/test_kea_tls_rotation.py::TestTheInvariantsBite`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ189`
- `tests/test_direct_socket_lock.py::TestTheSetupGateAndTheWriterJudgeTheTrustByCertificate`
- `tests/test_kea_tls_rotation.py::TestClientIdentity`
- `tests/test_kea_tls_rotation.py::TestTheConnectionFormJudgesTheClientPair`
- `tests/test_kea_tls_rotation.py::TestTheInvariantsBiteTooQ191`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ191`
- `tests/test_direct_socket_lock.py::TestTheSecondPassOfQ191`
- `tests/test_kea_tls_rotation.py::TestSplitTrust`
- `tests/test_kea_tls_rotation.py::TestCaState`
- `tests/test_kea_tls_rotation.py::TestClientState`
- `tests/test_kea_tls_rotation.py::TestTheInvariantsBiteTooQ192`
- `tests/test_kea_tls_worlds.py::TestTheSecondPassOfQ192`
- `tests/test_kea_tls_rotation.py::TestAFailedRecoverySaysWhatHappened`
- `tests/test_kea_tls_worlds.py::TestTheRecoveryNamesActionsThatWork`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ193`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ193`
- `tests/test_kea_tls_worlds.py::TestTheSecondPassOfQ193`
- `tests/test_kea_tls_rotation.py::TestCaIdentity`
- `tests/test_kea_tls_rotation.py::TestCopiesDir`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ194`
- `tests/test_kea_tls_rotation.py::TestRecoveryBesideAnExternal`
- `tests/test_kea_tls_rotation.py::TestTheSmallOnesOfQ195`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ195`
- `tests/test_kea_tls_rotation.py::TestCaIdentityIsTheVerifier`
- `tests/test_kea_tls_rotation.py::TestOneDaemonOneTarget`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ196`
- `tests/test_kea_tls_rotation.py::TestTheDaemonsVerifierJudges`
- `tests/test_kea_tls_rotation.py::TestTheValueFamiliesAgainstTheRealCli`
- `tests/test_kea_tls_rotation.py::TestTheCliGateIsBounded`
- `tests/test_kea_tls_rotation.py::TestTheStaleRecords`
- `tests/test_kea_tls_rotation.py::TestHygieneOfQ197`
- `tests/test_kea_tls_rotation.py::TestTheNameWorldsOfRotate`
- `tests/test_kea_tls_rotation.py::TestARefusalChangesNothing`
- `tests/test_kea_tls_rotation.py::TestStaleIsAFactAboutTheDaemon`
- `tests/test_kea_tls_rotation.py::TestTheAkiAndNameRowsOfQ198`
- `tests/test_kea_tls_rotation.py::TestPreparedCaThatCannotNameAHost`
- `tests/test_kea_tls_rotation.py::TestTheSmallOnesOfQ198`
- `tests/test_direct_socket_lock.py::TestQ198TheSetupAndTheFormsAfterTheRecordsChange`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ198`
- `tests/test_config_merge.py::TestTheCertificateNameRuleInTheInstallerMerge`
- `tests/system/test_boundaries.py::test_22_l_a_rotation_refused_by_a_name_on_the_second_daemon_leaves_the_first_daemons_records_as_they_were`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ197`
- `tests/test_kea_tls_rotation.py::TestADaemonLeftBehindIsAFact`
- `tests/test_kea_tls_rotation.py::TestTheStringTypeFamily`
- `tests/test_kea_tls_rotation.py::TestACleanupReportsWhatHappened`
- `tests/test_kea_tls_rotation.py::TestARecordIsTheGroupOfItsFiles`
- `tests/test_kea_tls_rotation.py::TestARecordCarriesItsDestination`
- `tests/test_kea_tls_rotation.py::TestTheSshHostIsTheTarget`
- `tests/test_kea_tls_rotation.py::TestAForgetPersistsItsFactBeforeItDeletes`
- `tests/test_kea_tls_rotation.py::TestAnOrphanIsJudgedByItsPreviousPair`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ200`
- `tests/test_kea_tls_rotation.py::TestTheLabRoutesByMachine`
- `tests/test_kea_tls_rotation.py::TestTheRolesOfACertificateAreBoundByOrder`
- `tests/test_kea_tls_rotation.py::TestARecoveryJudgesTheRecordGroup`
- `tests/test_kea_tls_rotation.py::TestRotationBookkeepingIsDurable`
- `tests/test_kea_tls_rotation.py::TestTheGroupVerdictIsOneJudgment`
- `tests/test_kea_tls_rotation.py::TestTheHealthAndTheFlashesTellTheStateTheyAreIn`
- `tests/test_kea_tls_rotation.py::TestAScopedAddressIsRefused`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ201`
- `tests/test_kea_tls_rotation.py::TestAPendingNoteBelongsToItsGeneration`
- `tests/test_kea_tls_rotation.py::TestACertificateThatNamesNothingProvesNothing`
- `tests/test_kea_tls_rotation.py::TestAGrandfatheredHostStaysOnItsRecord`
- `tests/test_kea_tls_rotation.py::TestOneDaemonIsOneTargetParkedIncluded`
- `tests/test_kea_tls_rotation.py::TestTheUrlIsJudgedByEveryName`
- `tests/test_kea_tls_rotation.py::TestAPendingNoteIsNotAcknowledgeable`
- `tests/test_kea_tls_rotation.py::TestTheDependencySetReadsFailClosed`
- `tests/test_kea_tls_rotation.py::TestTheSmallOnesOfQ202`
- `tests/test_kea_tls_worlds.py::TestTheLeafShapesOfQ202`
- `tests/test_incident_store_locking.py::test_a_rotation_pending_note_is_not_refreshed_under_another_ca_fingerprint_on_the_real_table`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ202`
- `tests/system/test_boundaries.py::test_22_q_a_parked_twin_of_the_target_refuses_the_rotation_and_no_daemon_is_touched`
- `tests/system/test_boundaries.py::test_22_r_a_second_rotation_over_an_unresolved_note_with_the_store_down_refuses_and_the_note_survives_a_restart_of_jen`
- `tests/system/test_boundaries.py::test_22_s_a_hand_placed_certificate_that_names_nothing_refuses_the_rotation_before_the_daemon_is_touched`
- `tests/test_kea_tls_rotation.py::TestTheSmallOnesOfQ203`
- `tests/test_config_revisions.py::TestTheRestoreRouteIsHeldToItsSiblingsGate`
- `tests/test_direct_socket_lock.py::TestQ201TheSetupAsksAboutItsOwnRecord`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ201`
- `tests/system/test_boundaries.py::test_22_o_a_role_swapped_ssh_host_and_a_group_with_only_a_previous_pair_are_refused_before_anything_is_installed`
- `tests/system/test_boundaries.py::test_22_p_a_note_the_database_could_not_take_after_the_commit_stays_pending_and_health_finishes_it`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ200`
- `tests/system/test_boundaries.py::test_22_n_a_record_whose_ssh_host_moved_to_another_machine_is_refused_before_anything_is_installed_on_either_daemon`
- `tests/test_kea_tls_rotation.py::TestTheSecondPassOfQ199`
- `tests/test_direct_socket_lock.py::TestQ199TheForgottenRecordDoesNotTakeTheAnswerWithIt`
- `tests/test_direct_socket_lock.py::TestQ199TheSetupAfterARotationLeftADaemonBehind`
- `tests/test_direct_socket_lock.py::TestQ199TheExtraServersSaveNamesWhatItDrops`
- `tests/test_direct_socket_lock.py::TestQ199TheSmallOnes`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ199`
- `tests/system/test_boundaries.py::test_22_m_a_daemon_a_rotation_left_behind_is_a_fact_the_setup_names_the_action_and_removal_with_a_setup_recovers`
- `tests/test_direct_socket_lock.py::TestTheSecondPassOfQ197`
- `tests/test_kea_tls_worlds.py::TestEveryValueFamilyIsARow`
- `tests/test_kea_tls.py::TestTheUnsafeReplacementPathIsGone`
- `tests/test_direct_socket_lock.py::TestQ197TheNameWorldsOfTheHttpsSetup`
- `tests/test_direct_socket_lock.py::TestQ197TheHostNameTheFormSavesIsTheNameACertificateCanCarry`
- `tests/test_direct_socket_lock.py::TestQ197TheSetupAsksTheOneDaemonQuestion`
- `tests/test_direct_socket_lock.py::TestQ197ARemovedSocketDropsItsRecord`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ197`
- `tests/system/test_boundaries.py::test_22_k_a_ca_whose_only_usage_is_any_extended_key_usage_refuses_an_https_setup_naming_the_daemons_verifier`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ196`
- `tests/system/test_boundaries.py::test_22_j_a_ca_a_real_verifier_rejects_refuses_an_https_setup_and_health_names_the_restriction`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ195`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ194`
- `tests/system/test_boundaries.py::test_22_i_a_recovery_that_cannot_write_its_certificate_records_is_refused_before_any_host_changes`
- `tests/test_kea_tls_worlds.py::TestTheWorldsOfTheLab`
- `tests/test_kea_tls_worlds.py::TestEveryInputOfTheModuleIsARow`
- `tests/test_direct_socket_lock.py::TestTheWorldsOfTheSetupHarness`
- `tests/test_direct_socket_lock.py::TestSetupWithADamagedCaOrClientPair`
- `tests/test_invariant_sweeps.py::TestS15TheCaIsReadThroughCaState`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ192`
- `tests/system/test_boundaries.py::test_22_h_a_damaged_ca_refuses_an_https_setup_and_is_replaced_only_by_an_acknowledged_rotation`
- `tests/test_direct_socket_lock.py::TestTheSetupGateJudgesTheClientPairByCertificate`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ191`
- `tests/test_kea_tls_rotation.py::TestWhoIsOnJensCaIsDecidedByCertificatesNotPaths`
- `tests/test_kea_tls_rotation.py::TestALegacyUrlWithAPasswordNeverReachesText`
- `tests/test_kea_tls_rotation.py::TestTheInvariantsBiteTooQ190`
- `tests/test_kea_changeset.py::TestEveryEntryOfTheNoteHasAShape`
- `tests/test_servers.py::TestAnIncidentJenCannotReadIsKeptAndSaid`
- `tests/test_invariant_sweeps.py::TestS13ATrustPathIsNeverComparedAsAString`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ190`
- `tests/test_direct_socket_lock.py::TestANewEntryStillInTheConfigIsNotNoSocketReferencesTheFiles`
- `tests/test_kea_changeset.py::TestTheSetAsideClearsOnlyWhatItCopied`
- `tests/test_kea_host.py::TestOnlyTheChannelsFailuresAreFailedReads`
- `tests/test_servers.py::TestAcknowledgingAnIncidentAboutACertificateRecordsThatJenDoesNotKnow`
- `tests/test_kea_changeset.py::TestMalformedNote`
- `tests/test_incident_store_locking.py::test_a_note_that_is_not_a_note_is_refused_unchanged_by_every_writer`
- `tests/test_servers.py::TestAnUnreadableRecoveryRecordIsSetAsideNeverOverwritten`
- `tests/test_kea_host.py::TestReadConfigIsATransportBoundaryToo`
- `tests/test_direct_socket_lock.py::TestThePreReadIsACallSiteToo`
- `tests/test_direct_socket_lock.py::TestAFirstSocketThatPresentsAnotherCertificateIsOneAnswer`
- `tests/test_direct_socket_credentials.py::TestTheProbeRowsOfQ189`
- `tests/test_health_center.py::TestKeaTlsExpiry`
- `tests/test_kea_changeset.py::TestAnUnprovedRecoveryIsAPersistentIncident`
- `tests/test_kea_changeset.py::TestTheIncidentNoteQ188`
- `tests/test_incident_store_locking.py::test_two_workers_recording_two_servers_both_land`
- `tests/test_incident_store_locking.py::test_two_workers_on_a_row_that_already_exists_neither_deadlocks_nor_loses_its_update`
- `tests/test_servers.py::TestARecoveryThatWasNotProvedIsShownUntilItIsAcknowledged`
- `tests/test_invariant_sweeps.py::TestS11bASocketEntryNeverReachesText`
- `tests/system/test_boundaries.py::test_22_a_failed_write_of_jens_settings_after_a_socket_change_puts_the_daemons_sockets_back`
- `tests/system/test_boundaries.py::test_22_b_a_replacement_that_never_answers_puts_the_working_socket_back`
- `tests/system/test_boundaries.py::test_22_c_an_https_replacement_whose_write_fails_puts_the_sockets_and_the_certificate_back`
- `tests/system/test_boundaries.py::test_22_d_an_https_replacement_whose_local_commit_fails_stops_with_the_previous_material_back`
- `tests/system/test_boundaries.py::test_22_e_a_ca_rotation_whose_promotion_fails_leaves_every_endpoint_answering_on_the_old_ca`
- `tests/system/test_boundaries.py::test_22_f_a_rotation_with_a_missing_record_is_refused_and_nothing_on_either_host_changes`
- `tests/system/test_boundaries.py::test_22_g_a_rotation_with_the_ca_bundle_an_alias_of_jens_ca_still_re_issues_and_answers`

### LOG-CACHE-002 - What a cache remembers about its readers is bounded by what is in flight, an unrelated key never waits, and a read begun before a clear is not kept
**Rule.** A second reader of the SAME key waits for the first one's read through a table of in-flight reads whose entries live only as long as their read - never one lock per key kept for the life of the process,
and never a striped set that lets an unrelated key's hung read hold another server's inside one budget; a `clear()` while a read is on the wire keeps that read's answer out of the cache.
**Established.** Q178 (`_per_key` grew one Lock per distinct (host, user, config path, id, path); the entry's 64 striped locks were tried and failed the model walk's E1 in CI, so the table is of in-flight reads).
**Enforced at.** `log_tail._flying` / `_flying_paths` and the generation counter in `log_tail.tail` and `log_tail.path_for`.
**Tests.**
- `tests/test_log_tail.py::TestTheGatesAreBounded`

### PROBLEMS-IDENTITY-002 - Rows of an earlier endpoint generation never suppress, trigger or absorb a replacement endpoint's problems
**Rule.** A Problems row belongs to the generation of the server id it was recorded under; the generation (`client_problems_gen:<id>`, part of the unique key) is incremented in the same transaction that clears the
server's progress when its identity (host, user, config path - never the display name) changes, and that transaction closes every open row of the older generations (resolved, with the pending qualification and
failed-attempt marker cleared). Every statement that reads or writes a server's rows filters by the current generation; the inbox says "(earlier host)" beside an earlier generation's rows and the dashboard never
counts them. The three statements that do not filter apply to every row of a server by design: the time-based resolution of any idle row, the 30-day retention prune, and the closing of a REMOVED server's open rows
(its number may be given to a new server, which must inherit nothing). The Problems page lists an earlier generation's rows only while they are the replacement's recent past (still active within the last 24 h
before the replacement), and the kind chips count only what is open now.
**Established.** Q178 (the beta.8 review: a replaced host inherited the old host's `alerted_at`, its failed-delivery retries and its open row's counts).
**Enforced at.** `client_problems._reset_if_endpoint_changed` and `_generation`, and migration 36 (`uq_client_problem_gen`; since migration 47 the generation is in `uq_client_problem_duid`).
**Tests.**
- `tests/test_client_problems_db.py::TestAReplacedHostIsANewGeneration`
- `tests/test_migrations.py::TestMigration36ProblemsGeneration`
- `tests/test_client_problems_db.py::TestTheInboxShowsOnlyTheReplacementsRecentPast`
- `tests/test_problems_generation_source.py::TestEveryStatementCarriesTheGeneration`

### PRIV-001 - Jen's own box has no sudoers grant: a privileged run is asked for by an empty file, removed first, and the earlier grant goes only after its replacement works
**Rule.** No `sudo` argument list for Jen's own box exists under `jen/` or `plugins/` outside `jen/services/privileged.py`, whose one such list is the earlier grant's command, byte for byte,
reached only while the path unit is not active. A request is an empty file in `/run/jen` (the unit's own runtime directory, `0700`), written without following a link; root never reads a
byte of it. The root script removes the request before it reads the layout or anything else that can make it return, through a handle on the directory opened without following a link,
whatever the entry is. `/etc/sudoers.d/jen` is removed only after systemd says both path units are active, and a failure of systemd leaves it in place. No release ships a sudoers file.
The conversion never depends on `sudo`: `jen.service` runs it as root before every start, with no path on the command line and after the layout check.
**Established.** Q213.
**Enforced at.** `jen/services/privileged.py` (`request`, `converge_at_startup`), `jen-update-root.py` (`consume_trigger`, `converge_triggers`, `main`), `jen-update.path`,
`jen-plugin-install.path`, `jen.service.template`.
**Tests.**
- `tests/test_sudoers_command_matching.py::TestNoSudoOnJensOwnBox`
- `tests/test_sudoers_command_matching.py::TestTheTriggerIsOneName`
- `tests/test_sudoers_command_matching.py::TestTheAppAsks`
- `tests/test_sudoers_command_matching.py::TestRootRemovesTheTriggerFirst`
- `tests/test_sudoers_command_matching.py::TestTheTriggerGoesBeforeAnythingThatCanReturn`
- `tests/test_sudoers_command_matching.py::TestTheGrantGoesAfterItsReplacementWorks`

### HOST-001 - A sudo that refuses is a Kea host with no callable helper, whichever sudo it is
**Rule.** A refusal from sudo or from sudo-rs (Ubuntu 26.04) when the helper is called reads as "the helper is missing", never as a failure of a helper that ran.
**Established.** Q288 (row E6: a Kea host on 26.04).
**Enforced at.** `jen/services/kea_host.py` (`_looks_missing`).
**Tests.**
- `tests/test_q288_u_sudo_rs.py::test_a_refusal_of_either_sudo_is_a_host_with_no_callable_helper`
- `tests/test_q288_u_sudo_rs.py::test_a_helper_that_ran_is_not_missing`

### HOST-002 - "Is the file there" on a Kea host has three answers
**Rule.** Whether a configuration file is on a Kea host is asked through the helper, which looks as root; "not there" is said only by a look that was allowed to see, and a look that failed changes nothing and is said as a look that failed
**Established.** Q290 (the pass on 7.4.2: PY, ISC's `/etc/kea` is 0750, and `test -f` as the SSH user called an existing `kea-dhcp6.conf` missing after "Disable IPv6" had stopped the daemon).
**Enforced at.** `jen/services/kea_host.py` `config_presence`; `jen/services/kea6.py` (the IPv6 switch).
**Tests.**
- `tests/test_q290_u_ipv6.py::TestThreeAnswers`
- `tests/test_q290_u_ipv6.py::TestEnableSaysWhichOfTheThree`
- `tests/test_q290_u_ipv6.py::TestNoOtherCodeAsksWhetherAKeaFileExists`

### HOST-003 - A Kea file a form takes values from is read by the helper, and a look that failed is said
**Rule.** A form that takes values from a Kea configuration file on a host reads it through the helper's `read-config` first, and with the SSH user's `cat` only where the helper gives no file. A file that is there and could not be opened or parsed is named on the page; a file that is not there is not
**Established.** Q290 (QJ: ISC's `/etc/kea` is 0750, so "Author a starting config" took nothing from the other daemon's file and the Control Agent's, and said nothing; measured on a real host with ISC's Kea 3.0.5 packages and helper builds 26 and 27).
**Enforced at.** `jen/services/kea_host.py` `read_conf_file`; `jen/routes/settings/authoring.py` `_author_kea_detect`.
**Tests.**
- `tests/test_q290_x_authoring.py::TestReadConfFile`
- `tests/test_q290_x_authoring.py::TestTheAuthoringPage`
- `tests/test_q290_x_authoring.py::TestThePageSaysWhichOfTheTwo`

### HOST-004 - Installing a Kea package on a Kea host never removes or changes a package that is installed
**Rule.** `install-package` asks dpkg what is installed, leaves a daemon that is there alone, asks for the package of the family the host runs at exactly the installed common package's version, and asks apt for a dry run first: an answer that removes, upgrades or downgrades anything, or that it cannot read, installs nothing and names the packages. It is refused as well while dpkg has unfinished work (apt would finish it and restart that daemon), and where the distribution's Kea runs beside the kept file of ISC's removed daemon. The real line carries `--no-remove`. "Installed" is said only after dpkg and the daemon's file say so. Jen never sends the op to a helper older than build 28, and never to a host that said the daemon is there. A host with packages of both families is refused, not settled
**Established.** Q291 (the pass on 7.4.3: RK, the Install button asked for the distribution's package beside ISC's, and apt 3 on Ubuntu 26.04 removed ISC's Kea while Jen said "installed"; measured on 22.04, 24.04 and 26.04 with both families).
**Enforced at.** `jen-kea-helper` `op_install_package`, `_install_plan`, `_apt_plan`; `jen/services/kea_host.py` `install_package`; `jen/routes/settings/authoring.py` `install_kea_binary`; the kea-compat job `install-beside-isc`.
**Tests.**
- `tests/test_q291_u_install_package.py::TestWhatInstalledMeans`
- `tests/test_q291_u_install_package.py::TestAptsPlanIsReadFromItsOwnText`
- `tests/test_q291_u_install_package.py::TestTheOpAndTheLegacyScriptAgree`
- `tests/test_q291_u_install_package.py::TestTheLegacyScriptIsTheHelpersOwnText`
- `tests/test_q291_u_install_package.py::TestJenAsksInOrder`
- `tests/test_q291_u_install_package.py::TestTheLookAsTheSshUser`
- `tests/test_q291_u_install_package.py::TestTheRoute`
- `tests/test_q291_u_install_package.py::TestEveryPackageChangingAptLine`

### CERT-CHAIN-001 - An uploaded certificate chain is judged by a verifier that trusts ONE certificate, the top of the issuer path the upload holds
**Rule.** `chain_refusal` gives the verifying client exactly one trust anchor, so every certificate between the first and that anchor is judged (validity, CA flag, path length,
signature). A list of anchors lets the verifier stop at the first it can chain to. "Issuer not found" is never a refusal: the root is the client's. The top is chosen by which
certificate SIGNED which (`_chain_tops`), never by a name or the order of the paste; when the upload holds several tops there is one handshake for each, and the chain is accepted
when any accepts. Before them the verifier is asked with the box's own CA store and no uploaded anchor; when it accepts, the chain is accepted.
When it does not, its answer is evidence about the BOX: a client that trusts a top of the upload must COMPLETE the handshake ("issuer not found" from it is a refusal), and the one
pair that client cannot judge - a top and an issuer that is not in the upload - is judged by `_box_refusal`: the box trusting a certificate of that name that did not sign the top is
a refusal whatever key identifiers the certificates carry. The box's store answers that ONE question, whose key signed the top: nothing else about the box's own copy of the issuer
(its dates, its serial, its constraints) is read, and the box verifier's refusal is not a verdict (Q237). The top Jen tells the verifier to trust is asked what a verifier does not
ask of its own anchor: a top that signed a certificate of the upload and did not sign itself must carry basic constraints with CA set (`_not_a_ca`). The size and the count of the
upload are judged before anything is written, loaded or parsed, and the count is one forward scan (Q238, AW1: a pattern was quadratic in unterminated markers). Outside, by
decision: a certificate in the box's store that OpenSSL does not count as a CA is no certificate the box trusts.
One more answer is read from the box's signers (Q238, AW40): when the top names the key that signed it by an identifier, a signer must state none, state that one, or hold
the key it is derived from. It is the one property of the box's copy that is decided, because it is a property of the KEY and every copy that verifies the top holds that key.
What OpenSSL loads and serves is what was counted and judged (Q239, AX24): in the certificate and CA fields a block whose PEM label names a certificate and is not exactly
`CERTIFICATE` is refused, so no certificate reaches the wire under a spelling the checks do not read.
And it is true by construction (Q241, AZ1, AZ3): `cert_files` writes each field's distinct certificates out again as plain PEM blocks, `validate_cert_material` loads and judges
that text and the route writes that text. Nothing else of an upload reaches `certificate.crt`, `ca_bundle.crt` or `combined.crt`: not a line OpenSSL reads another way than Jen
(a BEGIN line with a space before it was judged and not served) and not a private key pasted into a certificate field (it was written into three files of mode 0644).
And it is true of what an upload leaves BESIDE those files (Q242, BA1, BA17): after the set is installed, the `.prev` copy of each of the three holds only the certificates
`cert_files` reads in it or is removed, and a `ca_bundle.crt` the upload did not write is removed. The copy `commit_file_set` makes is byte for byte, so an upload over files that
held a key used to move the key into three `.prev` files of mode 0644. The upload's three fields are read up to the judge's bound and no further (Q242, AW15).
**Established.** Q242 (BA1, BA17: the earlier copies; AW15: the bounded read). Q241 (AZ1, AZ3: the written text is the judged text). Q234 (AQ11, the verifier); Q213 (AS1, one anchor); Q235 (AT1 the box's store, AT2 the top by signature); Q236 (AU1, AU2: the box's answer is about the box);
Q237 (AV1 the top is a CA, AV2 the box lends its key and nothing else, AV31 the bounds first); Q238 (AW1 the scan, AW40 the key's identifier).
**Enforced at.** `jen/routes/settings/security.py::chain_refusal`, `::cert_files` (what is written), `::earlier_copies_not_cleaned` (what is left beside it).
**Tests.**
- `tests/test_a_chain_is_walked_to_its_top.py::TestTheWholePathIsJudged`
- `tests/test_the_anchor_is_chosen_by_what_verifies.py::TestARootAndItsEarlierCopy`
- `tests/test_the_anchor_is_chosen_by_what_verifies.py::TestTheBoxStoreJudgesTheTop`
- `tests/test_the_box_store_is_evidence_about_the_box.py::TestASupersededCopyInTheBoxStore`
- `tests/test_the_box_store_is_evidence_about_the_box.py::TestAWrongIntermediateIsRefusedWithAndWithoutKeyIdentifiers`
- `tests/test_the_box_store_is_evidence_about_the_box.py::TestWhatTheBoxAdds`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestTheBoxLendsItsKeyAndNothingElse`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestTheTopIsACaByTheRuleOfTheClientsBelowIt`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestAnExpiredCertificateOnNoPathDecidesNothing`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestTheBoundsComeFirst`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestTheTopNamesTheKeyThatSignedIt`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestTheScanOfTheUploadOnlyMovesForward`
- `tests/test_the_boxs_copy_is_the_boxs_own.py::TestWhatIsServedIsWhatWasJudged`
- `tests/test_a_fix_reaches_both_ends.py::TestTheChainIsJudgedByAVerifier`
- `tests/test_what_is_written_is_what_was_judged.py::TestTheRouteWritesWhatItJudged`
- `tests/test_what_is_written_is_what_was_judged.py::TestCertFiles`
- `tests/test_what_is_written_is_what_was_judged.py::TestTheRouteAndTheJudgeAskTheSameFunction`
- `tests/test_an_upload_leaves_no_key_beside_it.py::TestEveryFileOfTheDirectoryAfterAnUpload`
- `tests/test_an_upload_leaves_no_key_beside_it.py::TestACopyThatCannotBeCleanedIsSaid`
- `tests/test_an_upload_leaves_no_key_beside_it.py::TestCertificatesOnly`
- `tests/test_an_upload_leaves_no_key_beside_it.py::TestTheUploadIsNotReadPastItsBound`

### CERT-CHAIN-002 - The verdict on a Kea certificate chain is the same on every supported Python
**Rule.** A verified request to Kea's API uses `kea_tls_context()`: neither `VERIFY_X509_STRICT` nor `VERIFY_X509_PARTIAL_CHAIN`, whatever the Python or urllib3 default is.
**Established.** Q288 (row E5; Q237 rejected strict mode).
**Enforced at.** `jen/services/kea.py` (`kea_tls_context`, `_KeaHttpsAdapter`, `_KeaRequests.post`).
**Tests.**
- `tests/test_q288_u_tls_verdicts.py`
- `tests/test_q273.py`

### HIST-001 - A kea-dhcp6 configuration revision is not there while IPv6 is off
**Rule.** One definition (`servers._service_is_here`, `servers._revision_is_here`): a page, a download or a restore that names kea-dhcp6, by the query or by a stored revision, is a not-found while IPv6 is off. A stored `dhcp6` revision is
never restored, shown or downloaded then, and no command reaches kea-dhcp6 for it (its `config_transport6` survives IPv6 being turned off, so a restore of it would have reached `config-set` and `config-write`).
**Established.** Q283 (R2 of the pass on 7.4.0-beta.3).
**Enforced at.** `jen/routes/servers.py` (`_service_is_here`, `_revision_is_here`, `_history_service`, `_get_revision_or_flash`, the two downloads).
**Tests.**
- `tests/test_q283_history6.py::TestAKeaDhcp6RevisionIsNotThereWhileIpv6IsOff`
- `tests/test_q283_history6.py::TestEveryRouteThatTakesARevisionAsksTheOneDefinition`

### HA-001 - A steady HA state beside a partner that does not answer is not healthy, and Jen says who is answered, for kea-dhcp4 and kea-dhcp6, on every reader
**Rule.** One definition (`kea_ha.partner_unreachable`): a server in `hot-standby` or `load-balancing` whose `status-get` says the partner's `last-state` is `unavailable`, or that it is not in touch, is WITHOUT ITS PARTNER. That does not say it answers
clients (Q284, GC: it read "is serving alone", and a hot-standby standby without its primary answers NOBODY until Kea makes it `partner-down`; measured on kea-dhcp4 and kea-dhcp6 3.0.5, clients received and none answered): the server's own `scopes` says who is
answered (`kea_ha.answering`: nobody, its own share, or alone; one wording, `kea_ha.answering_sentence`). The Servers page (a danger badge, the sentence, the "no working backup" banner, no check mark), Health (`kea_ha_state`, `kea6_ha_state`, `kea_pair`), the REST
list (`ha_partner_unreachable` beside an unchanged `ha_state`), the dashboard's widget and the `ha_failover` alert (the state told is `<state> (partner unavailable)`, through the same delivery contract) all say it. Whether a SERVER rests is one function (`kea_ha.healthy`:
the two steady states beside a partner that answers, and the two states a passive-backup pair rests in) and whether the PAIR has a working backup is another (`kea_ha.pair_works`, Q285, HM: a steady state beside a partner that answers, or a passive-backup pair whose `passive-backup` server answers beside at least one live `backup` (Q286, KK); `backup` is nobody's working backup), which both banners and both HA rows of Health ask. The banner says "no server answers clients" only where no member may be answering (`kea_ha.member_answers`; Q286, JJ: a standby that answers nobody beside a primary that answers is what a standby is). `status-get` is asked only for a steady state and for `communication-recovery`, load balancing's own interim (Q285, HN), and the alert loop stays the one sender for kea-dhcp6.
"Kea did not say" is not "the partner answers" (Q284, FI): a `status-get` with no usable answer keeps what the loop last learned, sends no alert and turns nothing green (`kea_ha.look`, `kea_ha.reading`); after `kea_ha.MISSED_LOOKS` consecutive looks went
unanswered the heartbeat's state is told again only where the partner was NOT read unavailable, so silence never tells a recovery (Q285, HV). The state between is told once it has been read for `kea_ha.INTERIM_SECONDS`, counted in time from the first look that read it and kept across a look that learned nothing (`kea_ha.miss_look`; Q285, IJ: counted in looks it came two minutes late with the failed host off; Q284, FZ: a partner that restarts is unavailable for one `heartbeat-delay`); `partner-down` is told at once, so a failover is one alert or the two that
were kept (the maintainer, 2026-12-23), never more.
**Established.** Q283 (F2 of the pass on 7.4.0-beta.3); corrected by Q284 (GC, FI, FZ, D15 and D16 of the pass on Q283) and by Q285 (IJ, HM, HN, HV, HW of the pass on Q284); corrected by Q286 (JJ, KK of the pass on Q285).
**Enforced at.** `jen/services/kea_ha.py` (`partner_unreachable`, `answering`, `member_answers`, `healthy`, `pair_works`, `look`, `reading`); `jen/services/health.py` (`_ha_status_of`, `_kea_ha_state`, `_kea6_ha_state`, `_kea_pair`); `jen/services/alerts.py` (`check_ha4_in_the_loop`, `check_ha6_in_the_loop`); `jen/routes/servers.py` and `templates/servers.html`; `jen/routes/api.py` (`api_v1_servers`); `jen/services/dashboard_catalog.py` (`ha_state_widget`).
**Tests.**
- `tests/test_q283_pair_in_touch.py::TestTheDefinition`
- `tests/test_q283_pair_in_touch.py::TestHealthSaysThePartnerIsNotAnswering`
- `tests/test_q283_pair_in_touch.py::TestTheServersPageIsNotGreenBesideAPartnerThatDoesNotAnswer`
- `tests/test_q283_pair_in_touch.py::TestTheFailoverAlertTellsThatThePartnerIsNotAnswering`
- `tests/test_q284_ha.py::TestWhoIsAnswered`
- `tests/test_q284_ha.py::TestOneMissedStatusGetSaysNothing`
- `tests/test_q284_ha.py::TestTheInterimIsToldOnlyWhenItLasts`
- `tests/test_q284_ha.py::TestEveryReaderSaysThePartnerIsGone`
- `tests/test_q284_ha.py::TestAPassiveBackupPairAtRestIsNotAWarning`
- `tests/test_q284_ha.py::TestOneDefinitionOverTheWholeTree`
- `tests/test_q286_ha.py::TestJJWhoMayBeAnswering`
- `tests/test_q286_ha.py::TestKKAPassiveBackupPairWithTwoBackups`
- `tests/test_q286_ha_routes.py::TestJJTheBannerAsksEveryMember`
- `tests/test_q286_ha_routes.py::TestKKAPassiveBackupPairWithTwoBackups`
- `tests/test_q286_ha_routes.py::TestKKTheWidgetIsNotGreenForALonePartnerDown`
- `tests/test_q286_ha_routes.py::TestKKHealthKeepsSayingKeaDhcp6WasAMember`

### HA-002 - A server that serves is read before one that is not, and a choice is never pinned by a clock
**Rule.** `kea.get_active_kea_server` takes a primary in a state that serves (`kea_ha.SERVING_STATES`: `hot-standby`, `load-balancing`, `partner-down`, `passive-backup`, `communication-recovery`, `partner-in-maintenance`, `terminated`), then any server in such a state, before one that is `waiting`, `syncing`, `ready` or in a word Jen does not know: a failed primary that comes back answers in `waiting` with the leases of before the outage. It never stands before a first server that answered as no HA member (KEASTORE-027). The ten-second choice is not kept while the chosen server does not serve (where every server answered, so asking again costs no timeout), and a negative age, Jen's clock set back, is never fresh, here and in the cached readings of kea-dhcp6. kea-dhcp6 has a choice of its own, `kea.get_active_kea6_server`: kea-dhcp4's rules asked of kea-dhcp6. Every IPv6 read or write that used kea-dhcp4's choice takes it.
**Established.** Q286 (the pass on Q285: JW, a returning primary read while it still waited; KK, a dead server kept chosen for the length of a clock step). Q288 (LS: kea-dhcp6 stopped on the server kea-dhcp4 was read from took the IPv6 pages with it).
**Enforced at.** `jen/services/kea.py` (`get_active_kea_server`, the kea-dhcp6 health caches), `jen/services/kea6.py`, `jen/services/kea_ha.py` (`SERVING_STATES`).
**Tests.**
- `tests/test_q286_ha.py::TestJWAServingServerIsChosenBeforeOneThatIsNot`
- `tests/test_q286_ha.py::TestKKTheClockSetBack`
- `tests/test_q286_merge.py::test_KK_a_kea_dhcp6_look_from_the_future_is_not_fresh`
- `tests/test_q288_d_ha.py::TestLSKeaDhcp6IsChosenByItsOwnState`

### HA-003 - The alert loop's memory of a pair is ended by what the loop learns, not by how long a pass took
**Rule.** What the loop remembers of a daemon (`kea_ha._LAST_LOOK`) has no age bound for the loop itself: it is ended by a look that learned better, by `forget_look` (the daemon is down, the HA hook is not loaded), by `forget_looks` (IPv6 turned off, a server removed), or by `miss_look` after `MISSED_LOOKS` looks that learned nothing where the partner was not read unavailable. A reader allows 90 seconds, or two measured passes when a pass is longer. kea-dhcp4 whose hook was taken out is forgotten as kea-dhcp6 is. The fifteen seconds before an interim state is told are counted on the monotonic clock.
**Established.** Q286 (KK: a pass of more than 90 seconds never told the interim, and a removed hook kept "partner unavailable" for good; KH: nothing held the loop's own use of `miss_look`).
**Enforced at.** `jen/services/kea_ha.py` (`look`, `miss_look`, `forget_look`, `forget_looks`, `max_age`, `_now`), `jen/services/alerts.py` (`check_ha4_in_the_loop`, `check_ha6_in_the_loop`).
**Tests.**
- `tests/test_q286_ha.py::TestKHTheLoopsUseOfMissLook`
- `tests/test_q286_ha.py::TestKKAPassLongerThanNinetySeconds`
- `tests/test_q286_ha.py::TestKKWhatEndsTheLoopsMemory`
- `tests/test_q286_interim_clock.py::test_kh_the_interim_is_counted_on_the_monotonic_clock_not_the_wall_clock`
- `tests/test_q286_interim_clock.py::test_kh_a_wall_clock_set_back_does_not_hold_the_interim_back`

### HA-004 - "More than one HA group" is said of two groups only, from both daemons, on the page and in Health
**Rule.** `kea_ha.unsupported_grouping` merges relationships that share a (name, url) and is asked of each server's Dhcp4 map and, where kea-dhcp6 runs HA, Dhcp6 map, by the Servers page and Health's `kea_grouping`.
**Established.** Q288 (LT).
**Enforced at.** `jen/services/kea_ha.py` (`unsupported_grouping`), `jen/services/health.py` (`_kea_grouping`), `jen/routes/servers.py`.
**Tests.**
- `tests/test_q288_d_ha.py::TestLTOneRelationshipIsNotTwo`
- `tests/test_q288_d_ha.py::TestLTHealthAndTheServersPageAskBothDaemons`

### HCS-001 - A hostname-char-set is taken only by what a real Kea was seen taking
**Rule.** `kea_ddns.hostname_char_set_problem` is the only guard of the global `hostname-char-set` (Kea loads a pattern it cannot use there, and clients then get no name or no reply). It refuses what a record of the vector file shows Kea refusing and a collating name no record shows taken: a name is
taken only if Kea was seen taking it (the list is read from `tests/vectors/q282_hostname_char_set.json` by the test), a one-character element only when it is an ASCII letter, a pattern whose automaton passes about 100,000 states, a character above U+00FF, and a range reversed by its signed byte.
**Established.** Q282 (C8), Q283 (E3 and R5 of the pass on 7.4.0-beta.3: eight guessed names Kea refuses, non-letter elements, counts past libstdc++'s state limit, `[é-z]`).
**Enforced at.** `jen/services/kea_ddns.py` (`hostname_char_set_problem`, `_bracket_problem`, `_repeated`, `_COLLATING_NAMES`); `jen/routes/ddns.py` (`_hostname_char_set_refusal`).
**Tests.**
- `tests/test_q282_ddns_pure.py::TestJenAgreesWithEveryRecordOfKea`
- `tests/test_q282_ddns_pure.py::TestTheCollatingNamesJenTakesAreTheOnesKeaWasSeenTaking`
- `tests/test_q282_ddns_pure.py::TestTheCountsAndTheBytesKeaHolds`

## The browser surface (Q208)

### SESSION-001 - The idle deadline is one function, and the only request that moves it on purpose is a signed-in, CSRF-checked POST
**Rule.** `last_active` moves on every request a signed-in person's browser makes EXCEPT `/api/`, `/metrics`, `/static/`, `/session/touch` (its own writer) and a request marked `X-Jen-Poll: 1` (a page that refreshes itself: Health Center, HA
maintenance, a Trace watch, the update screen's second request, and a page that reloads itself, which marks the reload `?_poll=1` because a navigation cannot carry a header - and the query marker is a GET's: on a POST it is nothing - `session_timeout.extends()` is the one definition, it names `/static/` where the middleware returns before it, and it is asked in all three branches of the middleware); the one request that moves it ON PURPOSE is a CSRF-checked POST to `/session/touch`. The poll header can only STOP an extension, never
cause one, so a forged one is the forger's own loss and it is not a CSRF surface. `session_timeout.deadline(session, user)` is the one definition of when an idle session ends: the timeout middleware, the `X-Jen-Session-Expires` header
(an epoch second, or the word `off` when the person's timeout is off - never an absence - always beside `X-Jen-Session-Now`), the body attributes and `POST /session/touch` all read it. The touch
endpoint is `@login_required`, POST only and CSRF-checked like every POST, writes `session["last_active"]` and nothing else, is open to a person held at the forced password change, and is never reachable by an anonymous or cross-site request; a
missing, unreadable, naive or unrepresentable `last_active` is None, never "expired", and a timeout setting that is not a whole number of minutes from 0 to 1440 reads as 60, never as a 500 - and the same parser (`parse_minutes`, ASCII digits) is the one every writer of the setting uses. The browser takes a deadline only with the server's clock
beside it, ignores a reply older than one it has taken or computed from an older session state (`X-Jen-Session-Active`, the epoch second of `last_active`: the clock orders replies SENT, the state orders what they say; the state travels beside EVERY deadline, `off` included, and is `0` when the session has no readable `last_active`, and a reply without a numeric one is not ours), ignores a clock more than a day ahead of its own anchor, counts on a monotonic clock, holds ONE pending timer however often the tab is focused, leaves its dialog alone when a page reloads itself, and keeps its cross-tab value under a key that belongs to one sign-in (`session["login_id"]`, a label and not a secret, present on every signed-in page whatever the deadline says). An expired GET is sent to the sign-in page with `next=` only for an ordinary page - never for a POST, the sign-in and sign-out pages, `/api/`, `/metrics`, `/static/` or the session endpoints - and the sign-in page's
`_safe_next` is the only parser of it. There are two producers of that redirect, the timeout middleware (an expired session) and Flask-Login's unauthorized handler (an anonymous request), and both call `session_timeout.login_redirect_location`, so
they answer the same `Location` for the same request.
**Established.** Q208 (AX2); Q210 (AZ1-AZ4, AZ9: the poll header, `off`, the server's clock, the one coercion); Q215 (Z1-Z5, Z13, Z15-Z17, Z19: the dialog under a self-reload, the state beside every deadline, the poll that was not marked, one redirect builder, the GET-only query marker, `/static/`, the drift cap, the stacked timers, the login label). Q224 (AJ15: the Users page prints the minutes the server applies for an account; AJ14: an admin makes the idle timeout and login rate limiting stricter only, Q171's rule for the MFA mode).
**Enforced at.** `jen/services/session_timeout.py` (`deadline`, `extends`, `is_poll`, `announcement`, `login_redirect_location`), the `check_session_timeout` middleware and the `unauthorized_handler` in `jen/__init__.py`, `jen/routes/auth.py::session_touch`, and `templates/_session_watch.html`.
**Tests.**
- `tests/test_session_notice.py::TestDeadline`
- `tests/test_session_notice.py::TestTouch`
- `tests/test_session_notice.py::TestTheRedirectCarriesNext`
- `tests/test_session_notice.py::TestTheReturnAddress`
- `tests/test_session_notice.py::TestMiddlewareUnchanged`
- `tests/test_session_notice.py::TestAPollNeverExtends`
- `tests/test_session_notice.py::TestTheBootstrapSkipsTheSamePaths`
- `tests/test_session_notice.py::TestTheSettingIsReadOnce`
- `tests/test_session_notice.py::TestEveryDeadlineCarriesNow`
- `tests/test_session_notice.py::TestTheLoginIdIsPerLogin`
- `tests/test_session_notice.py::TestTheForcedChangeScreenHasTheNotice`
- `tests/test_session_notice.py::TestARepeatingReloadReadsTheDialog`
- `tests/test_session_notice.py::TestTheOneDefinition`
- `tests/test_session_notice.py::TestTheWatchScriptRuns`
- `tests/test_a_scoped_admin_reads_no_log.py::TestTheUsersPagePrintsTheMinutesTheServerApplies`
- `tests/test_a_scoped_admin_reads_no_log.py::TestAnAdminMakesThePolicyStricterOnly`
- `tests/test_a_rollback_is_refused_before_its_set.py::TestTheSecurityRatchetAndTheBounds`

### FIELD-001 - A field error's name is validated before it can reach an id lookup, and its message is only ever escaped text
**Rule.** `forms.flash_field(field, message)` stores a field error only when `field` fully matches `[a-z0-9_\-\[\]]{1,64}` (`fullmatch`, so a trailing newline is not a name); any other name, and any overflow past 20, is an ordinary
flash. The serialized list may not pass 2,000 bytes whatever its count (it travels in the 4,093-byte session cookie). Each item carries the path of the page its form was on, and the script moves an error under an input only on that
page (an item with no path, which beta.4 wrote, may land on any page). A full page that has no such input (the sign-in page, the forced password change, the second factor, the error page) prints a pending error as a plain flash, so one never outlives one
full page. The message is cut to 300 characters, reaches the page through `{{ message }}` (autoescaped) and reaches the DOM through `textContent`; the script finds the input with `getElementById('f-' + name)`, never a selector built from the name.
**Established.** Q208 (AX4; the name test written for it found that the entry's own `^...$` accepts a trailing newline, so the check is `fullmatch`); Q210 (AZ5: the byte budget and the form path).
**Enforced at.** `jen/services/forms.py` (`flash_field`, `take_field_errors`), the flash block of `templates/base.html` and the four standalone pages' own (`login.html`, `force_password_change.html`, `mfa_challenge.html`, `error.html`).
**Tests.**
- `tests/test_field_errors.py::TestFlashField`
- `tests/test_field_errors.py::TestTheMarkupEscapes`
- `tests/test_field_errors.py::TestAFieldNameThatIsNotAFieldNameIsAFlash`
- `tests/test_field_errors.py::TestAnErrorLandsOnItsOwnForm`
- `tests/test_field_errors.py::TestTheByteBudget`

### MARK-001 - A search mark is applied to escaped text, so the only markup in the output is the mark
**Rule.** `text.mark_match(text, q)` escapes every piece of `text` and `q` and wraps matches in `<mark>`; a client-supplied hostname that is itself markup is printed as text with or without a match, the marks are always balanced, and
`copy_cell`'s `data-copy` is the raw value (never a mark).
**Established.** Q208 (AX6).
**Enforced at.** `jen/services/text.py::mark_match` and `templates/_copy.html::copy_cell`.
**Tests.**
- `tests/test_search_mark.py::TestMarkMatch`
- `tests/test_search_mark.py::TestTheMacro`

## The sign-in pages' look (7.3.0)

### LOOK-001 - A stored value of the sign-in pages' look reaches a page only through one validator
**Rule.** The sign-in page, the MFA challenge and the forced password change page are drawn for a client that has not signed in, from nine rows of the `settings` table (five colors, an opacity, three
switches). `login_look()` is the one reader of them: each stored value passes `login_look_clean`, the rule the Save route applies (a color is `#` and exactly six hex digits, the opacity a number from 0 to
0.6 with at most two decimals, a switch `1` or `0`), and a missing or a failing value reads as its default, so text that was put in the table by any other road never reaches a page. Every color a page draws
is derived from those nine by `login_look_derive`; no template computes or names one. The two routes that write the rows are a superadmin's, and there is no route a client that has not signed in can ask
for the settings: the pages carry the look and nothing else of Jen's configuration. The Sign In button's text is the dark text or white, whichever reads better on the accent, and reaches 4.5:1 on every
accent.
**Established.** Q265.
**Enforced at.** `jen/routes/settings/branding.py` (`login_look`, `login_look_clean`, `login_look_derive`, `save_login_look`, `reset_login_look`) and `templates/_login_look.html`.
**Tests.**
- `tests/test_q265_b.py::TestOneReader`
- `tests/test_q265_b.py::TestHostileValues`
- `tests/test_q265_b.py::TestAnUpgrade`
- `tests/test_q265_b.py::TestAuthorization`
- `tests/test_q265_b.py::TestTheUnauthenticatedPage`
- `tests/test_q265_b.py::TestTheButton`

## What Kea keeps (the door, 7.3.0)

The ids of this section are `KEASTORE-nnn`; `STORE-001` above is a different rule and keeps its name.

### KEASTORE-001 - Kea's database is read and written through one door
**Rule.** Every statement over Kea's tables (`lease4`, `lease6`, `hosts`, `ipv6_reservations`, `dhcp4_options`, `dhcp6_options`) that a page, the REST API or the alert loop runs is in
`jen/services/kea_store/sql_engine.py`. A caller reads through a function of `jen.services.kea_store`, or holds `kea_store.statements()`: one connection that can run only the engine's named statements,
each moved from the module named in its docstring with its text unchanged, and that has no `execute`. Kea's database is opened by that engine and by exactly these, each SQL-only by decision and each
on a reviewed list with its reason: `jen/services/dbexport.py` (the export, the import and the migration of Kea's database, on a connection of its own), `jen/services/health.py` and
`jen/routes/database.py` (the "Kea database" check and the identifier repair), the names `jen.plugin_api` exports, and the bundled plugins. Outside the door no string of the program names one of
Kea's tables and nothing calls the driver's `connect`, except in the files those lists name. A number on a list only goes down. (7.3.0-beta.1 said the database "is opened in one module"; `dbexport`
was on no list then, and the first two counters did not see a statement written in pieces, a table named through a variable or the driver called directly: BO3 and BO4 of the pass on that beta.)
**Established.** Q261, Q262 (the lease half), Q263 (the reservation half, the alert loop's reads, and the whole-tree guard), Q265 (the two wider counters, `dbexport` on the lists).
**Enforced at.** `jen/services/kea_store/sql_engine.py` (`Statements`, `statements`, `statements6`) and `jen/services/kea_store/__init__.py`.
**Tests.**
- `tests/test_kea_store.py::TestTheDoorIsTheOnlyWayToKeasDatabase` (the whole tree: statements over Kea's tables per file, and every import of or reach for a function that opens Kea's database)
- `tests/test_kea_store.py::TestTheStatementsConnection`
- `tests/test_q259.py::TestEveryLeaseReaderAnswersWhatItAnswered` (every lease reader answers what it answered before it moved)
- `tests/test_q263.py::TestEveryReservationReaderAnswersWhatItAnswered` (every reservation reader and writer answers what it answered before it moved)

### KEASTORE-002 - "This lease is current" is one definition in two spellings, and a vector file holds them together
**Rule.** A lease is current when its state is 0 and its expiry is ahead. The SQL spelling is `leases_sql.ACTIVE_LEASE4` (and `ACTIVE_LEASE6`); the Python spelling, for a lease that did not come from a
query, is `kea_store.is_active(lease, now)` and nothing else. `tests/vectors/kea_store_active.json` is a table of lease rows with what each spelling says of each; the two agree on every row except the
ones the file marks: a lease that never expires (valid lifetime 4294967295) is current in Python, and Kea's database row for it carries `expire` = the moment of renewal, so the SQL predicate reads it as
past its expiry. A change to either spelling runs the vector against both.
**Established.** Q153 (the SQL spelling, whole-tree), Q260 (the Python spelling and the vector).
**Enforced at.** `jen/services/kea_store/model.py::is_active` and `jen/services/leases_sql.py`.
**Tests.**
- `tests/test_kea_store.py::TestActiveOnJensClock`
- `tests/test_kea_store.py::TestActiveIsOneDefinitionInTwoSpellings` (the vector's rows in the real `lease4`, judged by the predicate in the database and by `is_active` on the rows read back)
- `tests/test_active_lease.py::TestTheSourceHasOneSpelling`

### KEASTORE-004 - A read through the door names its scope, and the scope is applied inside the door
**Rule.** Every function of `jen.services.kea_store` that reads takes `scope`, keyword-only and with no default: `Scope.ALL`, or the subnets of the account (`access.scope_for_user()`) or of the API key
(`access.scope_for_key(row)`). A read whose statement carries the restriction applies it in the engine (`sql_engine.restrict`, which writes the clause `add_subnet_restriction` writes). A read whose
statement has no subnet in it answers for every subnet and takes `Scope.ALL` only, so a caller cannot believe it was restricted: that caller judges the row's subnet itself and says where in a comment.
The statements a caller runs on `kea_store.statements()` (Q263: the reservation half and the alert loop's reads) are NOT under this rule yet: each is the caller's own statement, restriction included, as it was before it moved, held by `tests/test_q263.py` for an account with every subnet and for one with a single subnet. (Sweep S16 holds something narrower: that a
function which reads the subnet map names a scoping word. A statement in a function that does not touch the map is held by the record alone.) The same is true of the functions a holder runs its lease
statements through (`lease_count_on`, `lease_rows_on`, `pool_use_on`, `held_rows_on`, `reservation_page_on`): they take no scope and the holder restricts. They come under this rule when they are
folded into scoped functions.
**Established.** Q260 (the scope and the two functions of the access layer), Q261 (the first reads through the door).
**Enforced at.** `jen/services/kea_store/__init__.py` (`_leases`, `_leases_of_every_subnet`), `jen/services/kea_store/sql_engine.py::restrict`, `jen/services/access.py` (`scope_for_user`, `scope_for_key`).
**Tests.**
- `tests/test_kea_store.py::TestEveryLeaseReadOfTheDoor`
- `tests/test_kea_store.py::TestTheEnginesRestrictionIsTheAccessRestriction`
- `tests/test_kea_store.py::TestAnAccountsScopeIsTheSubnetRestriction`
- `tests/test_kea_store.py::TestAnApiKeysScope`
- `tests/test_q259.py::TestEveryLeaseReaderAnswersWhatItAnswered` (every moved read, asked as an account with every subnet and as one with a single subnet, answers what it answered before the move)

### KEASTORE-006 - Which store Jen reads is a function of `jen.config`, never of a Kea reply
**Rule.** `kea_store.engine()` answers from `[kea_db]` alone: `host`, and the switches `leases` and `reservations` (each yes unless it says no), one resolution for leases and one for reservations.
It asks Kea nothing and opens no connection, so the same file gives the same answer with Kea down. A blank `[kea_db] host` means no Kea database: `get_kea_db()` raises a connection failure with that
reason and dials nothing (PyMySQL reads a blank host as the local machine), and so does the export's own connection (`dbexport._direct_kea_conn`, Q265: it dialed the local machine through 7.3.0-beta.1).
**Established.** Q260; Q265 (the export's connection).
**Enforced at.** `jen/services/kea_store/model.py::resolve` (pure), `jen/services/kea_store/__init__.py::engine`, `jen/config.py::AppConfig.apply` (the one reader of the two switches), `jen/models/db.py::get_kea_db`.
**Tests.**
- `tests/test_kea_store.py::TestTheModelImportsNothingOfJen`
- `tests/test_kea_store.py::TestTheEngineIsAFunctionOfKeaDb`
- `tests/test_kea_store.py::TestKeaDbsTwoSwitchesAreRead`
- `tests/test_kea_store.py::TestABlankKeaDatabaseHostDialsNothing`
- `tests/test_kea_store.py::TestTheDoorIsTheOnlyWayToKeasDatabase` (the export's connection refuses a blank host and hands the driver nothing)

### KEASTORE-003 - Kea is asked for its leases in pages of one limit, from one function
**Rule.** `lease4-get-page` is sent from one function (`api_engine._walk_every_lease`) with one limit (`LEASE_PAGE_LIMIT`, 1,000). No module outside `jen/services/kea_store/api_engine.py` sends a lease
command, and `lease4-get-all` is sent from nowhere. Kea's memfile backend answers a large `limit` in time that grows with its square: at 50,000 leases a limit of 100,000 took 25 seconds, and a limit of
a million stopped the daemon answering until it was killed. Kea also answers no DHCP packet while a lease command runs: `lease4-get-all` asked once every five seconds dropped packets at 50,000 leases,
and a walk in pages of 1,000 dropped none at 200,000 (measured on kea-dhcp4 3.0.5 and 3.2.1; `docs/ARCHITECTURE.md` section 3.18).
**Established.** Q265.
**Enforced at.** `jen/services/kea_store/api_engine.py` (`_walk_every_lease`, `LEASE_PAGE_LIMIT`, `MAX_PAGES`).
**Tests.**
- `tests/test_q265_engine.py::TestThePageLimit` (the walk's pages and their limit; the command's name and the key `limit` are each written once in the whole tree; no lease command outside the engine)

### KEASTORE-005 - A read of Kea's leases that could not be made is an error, never an empty answer
**Rule.** Where leases are read from Kea itself, a read that could not be made raises `StoreUnavailable` with a sentence: no server, no answer, the lease commands not loaded, a refusal, an answer that
is not a list of leases, one lease that cannot be read, pages that do not ascend. `None` is "asked, not there" and an empty list is "asked, none" (Kea's result 3). The reading of every lease
(`snapshot.LeaseSnapshot`) is whole or it is not a reading: a walk that fails is not kept, is not served, and does not make an older reading new again. A caller that decides something on a count (the
alert loop, the check before a subnet is deleted) therefore stops on a Kea that did not answer; it never reads "no leases".
**Established.** Q265.
**Enforced at.** `jen/services/kea_store/api_engine.py` (`_ask`, `_lease`, `_leases_of`, `_walk_every_lease`) and `jen/services/kea_store/snapshot.py::LeaseSnapshot.leases`.
**Tests.**
- `tests/test_q265_engine.py::TestAsking`
- `tests/test_q265_snapshot_model.py::TestTheWalk` (a seeded walk over every operation and fault; five rules after every step)
- `tests/test_q265_snapshot_model.py::TestOneWalkAtATime`

### KEASTORE-009 - A thread holds one connection of a Kea pool, and a wait for a pool ends
**Rule.** `kea_db()` and `kea6_db()` entered on a thread that is already inside one hand back the connection that thread holds (one connection for both when IPv6 is in the same database); only the
outermost block commits, rolls back and returns it. A door function called by a holder of `statements()` therefore runs on the holder's connection, wherever it is written. A wait for a pool whose every
connection is out ends after `POOL_WAIT_S` (20 s) with a connection failure, on all three pools. 7.3.0-beta.1 had neither: five routes took two of the Kea pool's ten connections each, and ten such
requests at one slow moment waited for an eleventh for ever (BO1 of the pass on that beta: every page that reads Kea, the REST API and the alert loop stopped until Jen was restarted). Jen's own pool is
NOT shared this way: a nested `jen_db()` is a connection of its own that commits by itself, and the wait limit is what ends a wait there.
**Established.** Q265.
**Enforced at.** `jen/models/db.py` (`_one_per_thread`, `kea_db`, `kea6_db`, `_pool_class`, `POOL_WAIT_S`).
**Tests.**
- `tests/test_q265_pool.py::TestOneConnectionPerThread`
- `tests/test_q265_pool.py::TestTheWaitEnds`
- `tests/test_q265_pool.py::TestEveryPoolIsBounded`
- `tests/test_q265_pool.py::TestTenAtOnce` (the measured failure: ten bulk releases at once under a held lock, the real pool)
- `tests/conftest.py` (`_no_thread_takes_two_kea_connections`: every test of the suite fails if a thread takes a second connection of a Kea pool while it holds one)

### KEASTORE-010 - Both engines answer every lease read with rows of one shape, and each difference has a name
**Rule.** Every lease function of `sql_engine.py` has a function of the same name and arguments in `api_engine.py`, and the door hands a caller whichever engine `jen.config` names; no caller knows which
answered. The nine statements of `Statements` that read the lease table (`sql_engine.LEASE_STATEMENTS`) are run only through the door's functions for holders, never by name from a module outside it.
The two records of what every reader answers from Kea's database (`tests/test_q259.py`, `tests/test_q263.py`) are run a second time with leases read from Kea, and an answer equals the record unless the
capture is named with its reason. The named differences of the engines themselves: a lease that never expires is current where leases are read from Kea and not current in Kea's database row; a lease
with no hostname is `""`, not NULL; rows equal in what a statement orders by come in address order; names are compared and sorted without regard to case, by their characters.
**Established.** Q265.
**Enforced at.** `jen/services/kea_store/__init__.py` (`_lease_engine`, `lease_count_on`, `lease_rows_on`, `pool_use_on`, `held_rows_on`, `reservation_page_on`).
**Tests.**
- `tests/test_q265_engine.py::TestBothEnginesHaveEveryFunction`
- `tests/test_q265_engine.py::TestLeaseStatements`
- `tests/test_q265_record_leases.py::TestEveryLeaseReaderAnswersTheSameFromKea`
- `tests/test_q265_record_reservations.py::TestEveryReservationReaderAnswersTheSameWithLeasesFromKea`

### KEASTORE-011 - A lease is changed in Kea by one command, a lease at a time, and a release is a lease that is gone
**Rule.** Releasing a lease deletes it, on both engines: Kea's database row is deleted (it was set to state 1, which is Kea's DECLINED), and where leases are read from Kea itself the lease is deleted with
`lease4-del`, which is written in one function (`api_engine._delete`) and is the only command of Jen's that changes Kea's leases. Kea's answer 3 (no lease at that address) is not a fault. Kea has no "all of
these or none": "delete stale" is one command a lease, the leases deleted before a fault stand, and the fault carries how many (`StoreUnavailable.done`), which the page says and the audit log records.
Jen's reading of the leases is forgotten after every write, whether it worked or not. The command goes to every configured server, the active one first (Q269, KEASTORE-019): Kea's HA never copies a lease command to the partner.
**Established.** Q266.
**Enforced at.** `jen/services/kea_store/api_engine.py` (`_delete`, `release_lease`, `delete_stale_leases`); `jen/services/kea_store/sql_engine.py` (`release_lease`); `jen/routes/leases.py` (`delete_stale_leases`).
**Tests.**
- `tests/test_q266_store.py::TestLeaseWritesThroughKea`
- `tests/test_q266_store.py::TestAReleaseIsADeleteOnMySQL`
- `tests/test_q266_routes.py::TestAReleaseDeletesTheLease`
- `tests/test_q265_engine.py::TestThePageLimit`
- `tests/test_q269_h.py::TestADeleteGoesToEveryServer`

### KEASTORE-012 - An install that reads no reservations says so on the pages that are the reservations, and counts none beside its leases
**Rule.** Where `jen.config` names no database for Kea's reservations, a route that IS the reservations (the Reservations blueprint, the three REST reservation routes) is answered with the store's own
sentence before it does anything: a page, a flash, or JSON with 503. A caller that reads reservations BESIDE the leases it shows asks for `statements(beside_leases=True)` and is never refused: where
`[kea_db]` holds leases or reservations it is that connection, and where it holds neither (no host, or both switches off) it is `no_database.NoReservations`, on which every statement that only reads the reservation tables answers what an empty table answers and every other statement
raises. That object opens nothing. A route shows a failure's own text only for the store's two exceptions (`kea_store.SAID_WHY`), in a clause of its own above its broad one; the broad one says what it
always said (sweep S11). Since 7.3.0-beta.4 (Q268, KEASTORE-017) an install with a Kea server and no database asks Kea for its reservations, so this sentence is the answer only of an install with neither a database nor a Kea server to ask.
**Established.** Q266 (BO5 of the pass on v7.3.0-beta.1).
**Enforced at.** `jen/services/kea_store/__init__.py` (`available`, `statements`, `SAID_WHY`); `jen/services/kea_store/no_database.py`; `jen/routes/reservations.py` (`_reservations_need_their_store`).
**Tests.**
- `tests/test_q266_store.py::TestNoDatabaseStatements`
- `tests/test_q266_store.py::TestWhichStatementsACallerGets`
- `tests/test_q266_store.py::TestARouteShowsOnlyTheStoresOwnSentence`
- `tests/test_q266_routes.py::TestAnInstallWithNoKeaDatabase`
- `tests/test_q266_routes.py::TestTheStoresOwnSentenceOnAPage`

### KEASTORE-013 - Where Jen reads Kea's leases is changed by a checked change, and Kea's answer is its test, never its choice
**Rule.** After setup `[kea_db] leases` has one writer, `facts.change_leases`, run on a superadmin's own request with a recent password confirmation. The place asked for must answer at that moment: Kea's
leases are read once from Kea itself, or the lease table is read from the database AND Kea's running configuration says its lease store is MySQL. A check that fails writes nothing and says why. The two
switches are written from Kea's answer only inside an operator's own save of a database (the setup wizard's Connect step, and Databases, Connections when a database is first named); an upgrade writes
neither. Of Kea's `lease-database` and `hosts-database` sections only the `type` is kept: they carry the database's password, which is never returned, stored or logged. The hook libraries an install needs
are one function (`kea_store.required_hooks`), read by Health, the wizard and the card.
**Established.** Q266.
**Enforced at.** `jen/services/kea_store/facts.py` (`detect`, `switches`, `change_leases`); `jen/routes/settings/infrastructure.py` (`save_kea_store`).
**Tests.**
- `tests/test_q266_store.py::TestTheCheckedChange`
- `tests/test_q266_store.py::TestWhatKeaSays`
- `tests/test_q266_store.py::TestRequiredHooks`
- `tests/test_q266_routes.py::TestTheCard`
- `tests/test_q266_routes.py::TestConnectionsWritesTheSwitches`

### KEASTORE-014 - Kea is not asked for a lease while its database holds one it stops on
**Rule.** kea-dhcp4 3.0.5 and 3.2.1 abort when `lease4-get` or `lease4-get-page` returns a lease whose hardware address is NULL in Kea's MySQL lease table, and a DHCP server that exits serves no
client. Where `[kea_db]` names a host, every lease command that reads asks that table first (`sql_engine.lease_rows_without_hwaddr`), and with one such row Kea is not asked: the read is refused with
a sentence that says how many and how to find them. So the checked change of where leases are read is refused by its first command and writes nothing. A table that cannot be read refuses nothing, and
an install with no Kea database has no table to ask. Kea's own commands write no such row (Kea binds NULL only for a lease object with no hardware address, and `lease4-add` refuses one); the rule
is for a row made by hand, by another tool or by a restored table.
**Established.** Q267 (the pass on 7.3.0-beta.2, BP1).
**Enforced at.** `jen/services/kea_store/api_engine.py` (`refuse_a_lease_kea_stops_on`, the first statement of `_ask`).
**Tests.**
- `tests/test_q267.py::TestKeaIsNotAskedForALeaseItStopsOn`

### KEASTORE-015 - A reservation has one name, its key, and its note is held by it
**Rule.** A reservation is named by `kea_store.reservation_key` (the IPv4 subnet, the identifier's type and the identifier: Kea's own unique index) in a URL, a form, a REST reply and the note Jen
keeps for it. The table `reservation_notes` is named in one module. A note that has a row id of Kea's database and no key (written before migration 42, or restored from a backup made before it) is
given its key from Kea's database before a note is next read or written, one note at a time and each on its own guard; a note whose reservation is not there is kept and marked, never deleted, and a
database that did not answer marks nothing. Kea is told which reservation by the key's own type and identifier. A URL by row id is answered with a redirect to the key's, and a reservation in a
subnet the caller may not see is answered as one that does not exist, by key as by row id.
**Established.** Q267.
**Enforced at.** `jen/services/reservation_notes.py`; `jen/routes/reservations.py` (`_host_of_key`, `_kea_identifier`, `_old_url`); `jen/routes/api.py` (`_api_delete_reservation`); `jen/models/migrations.py` (`_m042_reservation_notes_res_key`).
**Tests.**
- `tests/test_q267.py::TestANoteIsHeldByItsKey`
- `tests/test_q267.py::TestANoteFromBeforeTheMigrationIsGivenItsKey`
- `tests/test_q267.py::TestAUrlByRowIdIsRedirected`
- `tests/test_q267.py::TestEditAndDeleteByKey`
- `tests/test_q267.py::TestRestCarriesTheKey`
- `tests/test_q268_c.py::TestTheDatabaseAKeyWasReadIn`
- `tests/test_q268_c.py::TestIdentifiersOf255Bytes`
- `tests/test_migrations.py::TestMigration42ReservationNotesResKey`

### KEASTORE-016 - A reservation in Kea's configuration file is written by Jen's change set, one per action
**Rule.** A reservation is written where Kea reads it from. In a hosts database it is Kea's own host command, sent from `jen/services/kea_store/host_writes.py` and from no route, service or
plugin. In Kea's configuration file it is a mutation of that configuration (`kea_config_edit.add_reservations4`, `replace_reservation4`, `delete_reservations4`) applied by
`kea_changeset.apply_change`, never a host command with `operation-target: memory`: that changes the running configuration outside the change set, whose digest guard then reads Jen's own
reservation as a stranger's change. One action of a person is ONE change set, however many reservations it carries (an import, a bulk delete): a `config-set` reloads Kea's lease file and
answers no DHCP packet while it runs (`docs/ARCHITECTURE.md` section 3.19). A change set that adds reservations adds all of them or none.
**Established.** Q268.
**Enforced at.** `jen/services/kea_store/host_writes.py` (`config_add`, `config_replace`, `config_delete`, `kea_add`, `kea_delete`); `jen/services/kea_config_edit.py` (the three mutators); `jen/routes/reservations.py`; `jen/routes/api.py`; `jen/routes/subnets.py` (`_finish_windows_import`).
**Tests.**
- `tests/test_q268_writes.py::TestOneChangeSetPerAction`
- `tests/test_q268_writes.py::TestTheRealChangeSet`
- `tests/test_q268_writes.py::TestAddReservations4`
- `tests/test_q268_b.py::TestNothingOutsideTheDoorSendsAReservationCommand`
- `tests/test_q268_b.py::TestExportAndImport`

### KEASTORE-017 - A reservation that could not be read is refused, never "none", and the engine is still `jen.config`'s
**Rule.** Reservations are read as rows of one shape from Kea's configuration file, from a hosts database asked through Kea, and from the `hosts` table (`kea_store/host_set.py`), and the door's
named statements are answered from them (`host_rows.HostRows`) wherever the table does not hold every reservation. A read that could not be made raises `StoreUnavailable` with a sentence: it is
never an empty answer. A condition a caller wrote that the row implementation does not know raises: it is never read as "every row". Which engine reads Kea's database reservations is a function
of `jen.config` alone (KEASTORE-006): Kea's answer adds rows and tests a superadmin's checked change (`facts.change_hosts`), and never chooses. Every statement of `sql_engine.Statements` that reads
the reservation tables is written for rows or is on the reviewed list of the ones left to the table; `reservation-get-page` is sent from one function, with one limit, and only to a Kea whose own
configuration names a hosts database. Nothing of a `config-get` reply is kept but the reservation rows and whether a hosts database is named.
**Established.** Q268.
**Enforced at.** `jen/services/kea_store/host_set.py` (`config_part`, `database_rows_from_kea`, `read`); `jen/services/kea_store/host_rows.py` (`conditions`, `HostRows`, `LEFT_TO_THE_TABLE`); `jen/services/kea_store/__init__.py` (`statements`, `reservations_readable`); `jen/services/kea_store/facts.py` (`change_hosts`).
**Tests.**
- `tests/test_q268_rows.py::TestParity`
- `tests/test_q268_rows.py::TestTheWholeClass`
- `tests/test_q268_rows.py::TestTheConditions`
- `tests/test_q268_set.py::TestConfigPart`
- `tests/test_q268_set.py::TestDatabaseRowsFromKea`
- `tests/test_q268_door.py::TestTheDecisionTable`
- `tests/test_q268_door.py::TestTheCheckedChange`

### KEASTORE-018 - A decision is never made on a reservation list that could not be read
**Rule.** A function that needs the reservations of Kea's configuration file to decide or to change something calls `kea_store.require_config_rows()` first and refuses with the store's own sentence when
they cannot be read (Kea did not answer `config-get`): a delete, a bulk delete, an Add, an import and its dry run, a subnet delete, a lease release, the alerts' stale-reservation pass (which changes
no stored alert state and sends nothing), the Configuration Doctor's reservation checks and Investigation's "is this client reserved". What only shows a list may show what it has and says in the same answer
that the file's reservations are missing (`kea_store.CONFIG_NOT_SHOWN`, REST `"incomplete": true` and `"warning"`). What leaves Jen whole (the CSV exports, the DDNS reconcile, what a plugin is told) refuses through
`kea_store.refuse_if_file_may_hold()` whenever the file cannot be read: no earlier read of it answers for a file that cannot be read now (Q273; until then a file last read with none in it let the answer go out), and it asks Kea each time (Q274, KEASTORE-026). "Is this address or client taken" is one function over every source
(`kea_store.taken_by_another`), used by the Add form, the REST create and the import. Nothing is cleared, deleted, released or announced on an unreadable answer.
**Established.** Q269 (BR8, BR9, BR10, BR11, BR12, BR17, BR18, BR21, BR22 of the pass on v7.3.0-beta.4); Q270 (BS8, BS21, BS22, BS7: an unreadable cycle marks no new device as seen, stores no lease snapshot, resolves no held-by-another problem, and the REST timeline says so). Q273 (BU10 of the pass on v7.3.0-beta.8: the count of the last good read is gone).
**Enforced at.** `jen/services/kea_store/__init__.py` (`require_config_rows`, `refuse_if_file_may_hold`, `refuse_if_kea_stopped`, `config_reservations_unread`, `taken_by_another`); `jen/routes/reservations.py`; `jen/routes/api.py`; `jen/routes/subnets.py`; `jen/routes/leases.py`; `jen/services/alerts.py`; `jen/services/client_subject.py`; `jen/services/health.py` (`_doctor_hosts`).
**Tests.**
- `tests/test_q269_n.py::TestDeleteIsRefused`
- `tests/test_q269_n.py::TestAddAndImportAskEverySource`
- `tests/test_q269_n.py::TestSubnetDeleteAndRelease`
- `tests/test_q269_n.py::TestTheStaleAlertPass`
- `tests/test_q269_n.py::TestTheAlertLoopKeepsTheLeaseHalf`
- `tests/test_q269_n.py::TestInvestigationSaysSo`
- `tests/test_q269_n.py::TestDoctorAndHealthSaySo`
- `tests/test_q269_n.py::TestWhatLeavesJenWhole`
- `tests/test_q270_a.py::TestAnUnreadableCycleDoesNotMarkADeviceSeen`
- `tests/test_q270_a.py::TestTheSnapshotIsNotStoredHalfRead`
- `tests/test_q270_a.py::TestTheProblemsSweepKeepsWhatItCannotJudge`
- `tests/test_q270_a.py::TestRestAndTheDnsTabSaySo`

### KEASTORE-019 - A lease delete reaches every server of a pair, and a server that did not answer is named
**Rule.** Where more than one Kea server is configured and leases are read from Kea, `lease4-del` is sent to every server, the active one first (`api_engine._delete_on_every_server`), because Kea's HA never
copies a lease command to the partner and a sync puts a deleted lease back. Kea's 0 and 3 are both "done there"; a server that did not answer is reported by name in one sentence ("it can come back") and
does not undo the others; a fault of the active server is the error it always was and nothing else is asked. A bulk release and "delete stale" say it once per run. With one server, and where leases are read from
Kea's database, no second command is sent. Health's `kea_pair` check asks the servers themselves and warns on a pair that is not steady, on both servers saying the other is down, and on counts that differ by more than the tolerance.
**Established.** Q269 (plan R36).
**Enforced at.** `jen/services/kea_store/api_engine.py` (`_delete_on_every_server`, `release_lease`, `delete_stale_leases`, `Released`); `jen/routes/leases.py`; `jen/services/health.py` (`_kea_pair`); `jen/services/kea_ha.py` (`lease_counts`, `count_differences`).
**Tests.**
- `tests/test_q269_h.py::TestADeleteGoesToEveryServer`
- `tests/test_q269_h.py::TestOneServerAndTheDatabase`
- `tests/test_q269_h.py::TestTheReleasePages`
- `tests/test_q269_h.py::TestKeaPairHealth`

### KEASTORE-020 - An export never mixes kinds, and an export that could not read everything leaves no file
**Rule.** Which Kea export an install writes is the store's answer (`kea_store.export_kind`): Kea's MySQL tables where reservations are read from them (unchanged), the `kea-api` export where they are asked of Kea and
Kea names a hosts database, none where Kea keeps its reservations in its configuration file. A file of one kind is refused with a sentence on an install of the other kind before anything is touched
(`dbexport.StoreMismatch`, `raw_restore_refusal`, `api_restore_refusal`), by the restore and the confirmation page alike. Kea is asked before anything is written, and an export that
could not ask in full raises and leaves no file (`publish_backup`); the scheduled backup of an install with nothing to export skips the Kea part with one line and no error. What needs Kea's MySQL tables
(`kea_store.supports`: migrate, identifier repair, a table restore, the lease-table export, the database ping) is absent or refused with that one sentence and never a traceback.
**Established.** Q269 (plan R37, R38, R39).
**Enforced at.** `jen/services/dbexport.py` (`write_kea_api_export`, `write_kea_backup`, `import_kea_api`, `_require_sql_tables`); `jen/services/kea_store/__init__.py` (`export_kind`, `export_reservations`, `supports`); `jen/routes/database.py`.
**Tests.**
- `tests/test_q269_x.py::TestExportKind`
- `tests/test_q269_x.py::TestKeaApiExport`
- `tests/test_q269_x.py::TestTablesExportIsUnchanged`
- `tests/test_q269_x.py::TestBackupPart`
- `tests/test_q269_x.py::TestRestoreOfKeaApi`
- `tests/test_q269_x.py::TestSqlOnlyFeatures`

### KEASTORE-021 - A host command names the database store
**Rule.** Every host command Jen sends (`reservation-get`, `-add`, `-del` and `-update`) carries `"operation-target": "database"` beside the reservation, from `jen/services/kea_store/host_writes.py` and
nowhere else, and none carries `memory` (KEASTORE-016). Without it `reservation-get` of a client that is in both Kea's configuration file and its hosts database answers the FILE's copy (measured on kea-dhcp4
3.0.5, 3.2.1 and 3.3.4, MySQL and PostgreSQL: `docs/ARCHITECTURE.md` section 3.19), so a read, a delete, an add or a put-back that took it for the database's wrote one store with the other's contents. The
restore of a `kea-api` file (`dbexport._restore_kea_api_rows`) reads, deletes, adds and puts back in the database only, strips what `reservation-add` refuses from the put-back as from the add, and says an
outcome it cannot know (a transport failure) as "not known", never as written or failed. `reservation-get-page` is sent no target: Kea ignores it there, and the page's own source index is what Jen trusts.
**Established.** Q270 (finding 1 of an outside review on v7.3.0-beta.5, BS25, BS26, BS23).
**Enforced at.** `jen/services/kea_store/host_writes.py` (`_send`, `kea_get`, `kea_add`, `kea_delete`, `kea_update`); `jen/services/dbexport.py` (`_restore_kea_api_rows`, `import_kea_api`); `jen/services/kea_store/host_set.py` (`database_hosts_from_kea`).
**Tests.**
- `tests/test_q268_writes.py::TestKeaCommands`
- `tests/test_q270_r.py::TestEveryHostCommandNamesItsStore`
- `tests/test_q270_r.py::TestTheRestoreOfAKeaApiFile`
- `tests/test_q270_r.py::TestTheRestoreCounts`

### KEASTORE-022 - An Edit of a database reservation deletes nothing first
**Rule.** The Edit of a reservation kept in a hosts database (`jen/routes/reservations.py::_edit_in_database`) is ONE `reservation-update` of the whole reservation, and Jen never sends a `reservation-del` for
an Edit. Before anything is sent, where addresses are unique, another client's reservation of the same address in the same subnet in the DATABASE refuses the Edit: kea-dhcp4 answers such an update "Database
duplicate entry error" and has already removed the row (Kea's own defect, measured on 3.0.5, 3.2.1 and 3.3.4; `docs/ARCHITECTURE.md` section 3.19). A transport failure of the update is "may still be applied" and
nothing more is sent, since a second command on a reply that may yet arrive is how a late `reservation-del` removed a reservation the page called unchanged. A row that is gone after a refused update is
put back from the original, and the page says so. A reservation Jen could not read from Kea first is not edited: an update replaces the whole
reservation, and what the form does not show would be lost. The Edit POST asks `require_config_rows()` first, as the Delete does.
**Established.** Q270 (BS2, BS3, BS23, BS11 of the pass on v7.3.0-beta.5).
**Enforced at.** `jen/routes/reservations.py` (`_edit_in_database`); `jen/services/kea_store/host_writes.py` (`kea_update`).
**Tests.**
- `tests/test_q270_r.py::TestTheEditIsOneCommand`
- `tests/test_q270_r.py::TestTheEditReadsTheFileFirst`
- `tests/test_q270_r.py::TestTheEditOfAGlobalReservation`

### KEASTORE-023 - A plugin reads Kea's leases and reservations through Jen, and a failed read is never an empty list
**Rule.** No bundled plugin names a table of Kea's or opens Kea's database: its reads of leases and reservations are the reads of `jen.plugin_api` (`leases4`, `leases4_of_subnet`, `leases4_of_mac`, `leases4_of_macs`,
`reservations4`, and since Q279 the IPv6 ones of KEASTORE-034), which call the door (`jen/services/kea_store/`) and answer the same on every store. They catch nothing: a store that cannot be read raises, so a plugin cannot take "Kea did not
answer" for "Kea has none" without writing the `except` that does it. A plugin that DECIDES from a read stops on a failed one: DNS Sync plans nothing (`_SourceFailed`; its
planner removes every record of its own that is not wanted), Presence, IPAM and Network discovery raise their own strict failure. Every bundled manifest says `"kea_stores": ["sql", "api"]`; a plugin that does not name `"api"`, on an install
that reads a half of Kea's data from Kea itself, is marked on the Plugins page and named by Health, and is still loaded.
**Established.** Q271 (R41, R42, R43 of the 7.3.0 plan).
**Enforced at.** `jen/services/plugin_store.py` (`leases4`, `leases4_of_subnet`, `leases4_of_mac`, `leases4_of_macs`, `reservations4`); `jen/services/plugins.py` (`kea_stores_of`, `kea_store_ok`); `jen/services/health.py` (`_plugin_stores`).
**Tests.**
- `tests/test_q271.py::TestTheBundledPlugins`
- `tests/test_q271.py::TestAStoreThatCannotBeRead`
- `tests/test_q271.py::TestTheFourReadsFromKea`
- `tests/test_q271.py::TestTheChipAndHealth`
- `tests/test_kea_store.py::TestTheDoorIsTheOnlyWayToKeasDatabase`

### KEASTORE-024 - What a plugin is told is the whole of it or an error, and a plugin's credential follows no redirect
**Rule.** `plugin_api.reservations4()` answers every reservation Kea has or raises. On an install that reads reservations from Kea's tables while Kea's configuration file may hold some
too, a Kea that does not answer for the file is `StoreUnavailable`, never the table's rows alone: the read asks `kea_store.refuse_if_file_may_hold()` for Kea's file before it, and `kea_store.refuse_if_kea_stopped()` asks that Kea still answers after it (Q275). A plugin
that REMOVES what is no longer in its sources stops on every source and every setting it could not read: DNS Sync plans nothing for an IPAM source that failed (only "the table does not
exist" is an empty source) and for a saved subnet selection that is not a list of whole numbers. A lookup that could not be made changes no state: Presence marks nobody away from a lease
store it could not read. A request of a bundled plugin that carries a credential is opened with a redirect handler that refuses (`_open_no_redirect`); a 3xx answer is a failure and no
second request is made. No bundled `plugin.py` calls `urlopen`.
**Established.** Q272 (the five findings of the outside review of 7.3.0-beta.7; BT1, BT2 of the pass on it); Q275 (BW7 of the pass on v7.3.2: the second asking is a `version-get`, not a second `config-get`).
**Enforced at.** `jen/services/plugin_store.py` (`reservations4`); `jen/services/kea_store/__init__.py` (`refuse_if_kea_stopped`); `plugins/dns-sync/plugin.py` (`_ipam_for_subnets`, `_target_subnets_strict`, `_plan_for_target`, `_open_no_redirect`); `plugins/presence/plugin.py` (`_has_active_lease`, `_open_no_redirect`).
**Tests.**
- `tests/test_q272.py::TestEveryReservationOrARaise`
- `tests/test_q274.py::TestWhatLeavesJenWholeAsksKeaNow`
- `tests/test_q272_plugins.py::TestSyncWhileKeaDoesNotAnswer`
- `tests/test_q272_plugins.py::TestTheIpamSourceOnTheRealDriver`
- `tests/test_q272_plugins.py::TestAMalformedSavedScope`
- `tests/test_q272_plugins.py::TestDnsSyncNeverFollowsARedirect`
- `tests/test_q272_plugins.py::TestPresenceNeverFollowsARedirect`
- `tests/test_q272_plugins.py::TestPresenceReadsLeasesOnce`

### KEASTORE-025 - A request of Jen's own that carries a credential follows no redirect
**Rule.** A request Jen sends with a credential goes to the address that was saved and to no second one. Every request to Kea's API is made by `kea._post` (`allow_redirects=False`; a 3xx raises
`KeaRedirect`, and `kea_command` answers it as a call Kea did not answer: `result` 1, `transport` "error", a sentence that names the code and no address). Every request of the DDNS page's lookup is
sent with `allow_redirects=False` and passes through `_no_redirect`; a redirect on the Pi-hole sign-in ends the lookup, and the older API is not tried after one. In the whole product tree a `requests`
call says `allow_redirects=False` or is on the reviewed list of `tests/test_q273.py` with why it may follow one, and every `urlopen` and `build_opener` is on its second list. An alert's senders are
CRED-002's `alerts._post`; a bundled plugin's are KEASTORE-024's `_open_no_redirect`.
**Established.** Q273 (BU5, BU20, BU21 of the pass on v7.3.0-beta.8).
**Enforced at.** `jen/services/kea.py` (`_post`, `kea_command`); `jen/routes/ddns.py` (`_no_redirect`, `_provider_lookup`).
**Tests.**
- `tests/test_q273.py::TestTheKeaClientFollowsNoRedirect`
- `tests/test_q273.py::TestTheDdnsLookupFollowsNoRedirect`
- `tests/test_q273.py::TestEveryOutboundRequestOfTheTree`

### KEASTORE-026 - What leaves Jen as every reservation is read from Kea at that moment
**Rule.** An answer that leaves Jen as every reservation Kea has (the CSV exports, the DDNS reconcile, what a plugin is told) takes the reservations of Kea's configuration file from an asking
made for that answer, never from a reading that was kept: `kea_store.refuse_if_file_may_hold()` calls `host_set.config_part(whole=True)`, and the read that follows takes the file from that asking,
so the file's half is of the same moment as the database's half. A refusal that was kept still answers (it refuses, and a stopped Kea is not waited for once per caller). A form that decides on one
reservation may use the reading that was kept (`require_config_rows()`, KEASTORE-018).
**Established.** Q274 (BV13 and BV37 of the pass on v7.3.1: a reservation moved from Kea's database into its file by hand was in neither half for up to ten seconds, and DNS sync removed its record with Kea running).
**Enforced at.** `jen/services/kea_store/host_set.py` (`config_part`); `jen/services/kea_store/__init__.py` (`_config_unreadable`, `refuse_if_file_may_hold`).
**Tests.**
- `tests/test_q274.py::TestWhatLeavesJenWholeAsksKeaNow`

### KEASTORE-027 - A second Kea server answers for the first only when it says it runs HA
**Rule.** `kea.get_active_kea_server()` chooses a server other than the first configured one only when that server answers `ha-heartbeat` (Kea's own word that it runs HA; Jen does not ask whose
partner it is), and never when the first server itself last answered that it runs no HA (Q275: Kea's own `result` 2, never a timeout; `_active_server_cache["first_runs_ha"]`). Two servers with no HA between them have their own leases and their own configuration: with the first one down the answer is the first one, and every read through it is "did not answer". (Q277, BY4) A silence changes nothing: what the first server said stays, and only its own next answer replaces it (Q276, BX2, forgot it on a silence, and a first server that was up and slow let an HA pair's primary stand in). A first server that said "no HA", was restarted WITH HA and does not answer the heartbeat before it is asked again is treated as no HA until it answers (registered). (BX9, older; Q286, JK, registered) Jen reads its servers as ONE group: servers of more than one HA relationship, or an HA pair beside a server with other subnets, are not supported. Jen does not ask whose partner a server is, so the other pair's server may stand in; the Servers page says so where kea-dhcp4's configurations show it (`kea_ha.unsupported_grouping`), and the README and the admin guide say it in the same sentence.
The lease store (`kea_store/api_engine.py`) and the reservation store (`kea_store/host_set.py`) ask that one function.
**Established.** Q274 (BV24 of the pass on v7.3.1: the Leases page of a lease-file install showed the second server's empty list as the leases while the first was stopped; lease-file scenario 31 of the system run); Q275 (BW6 of the pass on v7.3.2: with three servers, a second one in HA with a third no longer stands in for a stopped first one that said it runs no HA).
**Enforced at.** `jen/services/kea.py` (`get_active_kea_server`).
**Tests.**
- `tests/test_q274.py::TestAServerThatIsNotAnHaPartnerNeverStandsIn`
- `tests/test_q274.py::TestASilenceNeverForgetsNoHa`
- `tests/test_q277_rows.py::TestBy4WithNothingOfJensFaked`
- `tests/test_q286_ha.py::TestJKMoreThanOneGroupIsSeen`
- `tests/test_q286_ha_routes.py::TestJKServersOfMoreThanOneGroupAreNamed`

### KEASTORE-028 - An IPv6 read of a database whose password Jen was not given is refused with the store's own sentence, before a connection
**Rule.** `kea_store.statements6` and every IPv6 read of `[kea6_db]` raise `NotOnThisStore` with `IPV6_DATABASE_WITHHELD` before any connection when that database's password is withheld. A page
shows that sentence and never "Check server logs", and no page reads `extensions.KEA6_DB_HOST` itself. Until Q277 the same gate refused IPv6 RESERVATIONS on an install with no IPv6 database
(`NO_IPV6_DATABASE`, `supports("ipv6")`); those are read from kea-dhcp6 since Q277 (KEASTORE-030) and the sentence, the feature key and the two private functions are gone. A page that is the
IPv6 reservations asks `kea_store.reservations6_readable()`, which dials nothing and says no only for a withheld password or an install with no Kea server.
**Established.** Q275 (the first Q of 7.4.0: on an install with no Kea MySQL database the IPv6 lists said "Could not load IPv6 leases. Check server logs for details." over an empty table and the cards showed zeros); narrowed by Q276 (leases) and Q277 (reservations).
**Enforced at.** `jen/services/kea_store/__init__.py` (`statements6`, `reservations6_readable`, `_all_rows6`).
**Tests.**
- `tests/test_q275_why.py::TestTheStoreSaysWhy`
- `tests/test_q275_why.py::TestTheIpv6PagesSayWhy`
- `tests/test_q275_why.py::TestWhoAsks`
- `tests/test_q277_engine.py::TestWhichEngine`
- `tests/test_q277_engine.py::TestTheTables`

### KEASTORE-029 - An IPv6 lease is read through the door with the caller's scope, from either engine, and a read that could not be made is an error
**Rule.** Every reader of Kea's IPv6 leases calls `kea_store.lease6_page`, `active_lease6_counts`, `lease6_to_release` or `release_lease6`, each with a required keyword `scope` of IPv6 subnet ids
(`access.scope6_for_user()` for an account). `kea_store.engine6()` chooses the engine from `jen.config` alone: `lease6` in `[kea6_db]` where that section names a host and does not say `leases = no`
(`[kea_db] leases` when it is not written), else kea-dhcp6 itself (`api_engine6`, the only module that sends a `lease6-` command; `lease6-get-all` is never sent). Both engines answer rows of one shape
(`kea_store/lease6.py`) with the same rows, counts, order and pages for the same query and scope; the scope is in the SQL statement and in the walk of the reading, so a lease of a subnet outside it is never
returned or counted. A read that could not be made raises `StoreUnavailable` with a sentence a page may show, never an empty list or a zero. A release reads the lease first, sends kea-dhcp6 the lease's own type
(a delegated prefix is not found without it), goes to every configured server with the active one first, and forgets the reading. Named differences: a lease that never expires is current from kea-dhcp6 and
not in Kea's database row (as KEASTORE-010 says for IPv4); the server asked is the one IPv4 is read from, and the server is never chosen by kea-dhcp6's own HA state (that state is asked, shown and alerted on from Q282, ALERT-001).
**Established.** Q276 (the second Q of 7.4.0: IPv6 leases were read by one SQL statement with the scope applied in Python by each caller, and an install with no Kea database had no IPv6 leases at all).
**Enforced at.** `jen/services/kea_store/__init__.py` (`engine6`, `_leases6`, `_leases6_of_every_subnet`, `lease6_page`), `jen/services/kea_store/api_engine6.py` (`_reply`, `_lease`, `_walk_every_lease`, `release_lease6`), `jen/services/kea_store/sql_engine.py` (`lease6_page`, `active_lease6_counts`).
**Tests.**
- `tests/test_q276_engine.py::TestTheDoor`
- `tests/test_q276_engine.py::TestWhichEngine`
- `tests/test_q276_engine.py::TestFromKeaDhcp6`
- `tests/test_q276_engine.py::TestAReadThatCouldNotBeMade`
- `tests/test_q276_engine.py::TestBothEnginesAnswerTheSameQ277`
- `tests/test_q277_rows.py::TestAReleaseSaysWhatTheSecondServerDid`
- `tests/test_q277_rows.py::TestTheInvestigationPageSaysNotRead`
- `tests/test_q277_rows.py::TestTheIpv6ReadingIsForgottenWhereTheIpv4OneIs`
- `tests/test_q276_engine.py::TestOneModuleSendsLease6`
- `tests/test_q276_engine.py::TestBothEnginesAnswerTheSame`
- `tests/test_q276_engine.py::TestTheStandInAnswersAsKeaDoes`
- `tests/test_q279_api6.py::TestLeases6`
- `tests/test_q279_api6.py::TestAReadThatCouldNotBeMade`

### KEASTORE-030 - An IPv6 reservation is read and written through the door, wherever kea-dhcp6 keeps it, with the caller's scope, and a read that could not be made is an error
**Rule.** Every reader of kea-dhcp6's reservations calls `kea_store.reservations6`, `reservation6_page`, `reservation6_counts`, `reservation6_by_key` or `reserved6_clients`, each with a required keyword
`scope` of IPv6 subnet ids. `kea_store.engine6_hosts()` chooses where the hosts database's rows come from, from `jen.config` alone: the tables `hosts` and `ipv6_reservations` in `[kea6_db]` where that
section names a host and holds reservations (`model.holds6`: with no `host` line under `[kea6_db]` the switch is `[kea_db]`'s when it is not written; with one it is yes unless it says no), else
kea-dhcp6 itself (`reservation-get-page`, started at the first hosts database: `from` 0, `source-index` 1; a page of source 0 is never taken for the database's). The configuration file's rows come from
kea-dhcp6's `config-get` on both. Rows have one shape (`kea_store/host6.py`), the same from every source, and both engines give the same rows, counts, order and pages. The scope is applied to every row
by the door, never left to Kea (a hosts row of a subnet kea-dhcp6 no longer has still comes back). A read that could not be made raises `StoreUnavailable` or `NotOnThisStore` with a sentence a page may
show, never an empty list or a zero; the one named exception shows Kea's tables alone with `CONFIG6_NOT_SHOWN` on a page that only lists, and `whole=True` (anything that leaves Jen or decides a write)
raises there too. A write goes to kea-dhcp6's hosts database when its configuration names one, with `"operation-target": "database"` beside the arguments (never `memory`, never none), else into its
configuration file through ONE `kea_changeset.apply_change("dhcp6", ...)`. `host6_writes` is the only module that sends a `reservation-add`, `-update`, `-del` or `-get` to dhcp6. Before a write Jen reads
every reservation whole and refuses a client or an address another reservation of the subnet holds (`host6.taken6`: Kea does not check its database against its file); addresses may be shared only where
kea-dhcp6 says `ip-reservations-unique: false`. An update sends back everything Kea held that was not edited (`host6_writes.edited6`: `reservation-update` replaces the whole reservation). The key of an
IPv6 reservation carries its family (`6~<subnet>~<type>~<hex>`), so it is never the key of an IPv4 reservation with the same numbers.
**Established.** Q277 (the third Q of 7.4.0: IPv6 reservations were two SQL statements against Kea's MySQL tables, with no edit, no notes, no export, and nothing at all on an install without that database). The Kea facts behind it (what kea-dhcp6 answers to each host command, by store) were measured on kea-dhcp6 3.0.5, 3.2.1 and 3.3.4.
**Enforced at.** `jen/services/kea_store/__init__.py` (`engine6_hosts`, `_all_rows6`, `_config6_beside_the_table`, `reservations6`, `reservation6_page`, `reservation6_by_key`), `jen/services/kea_store/host6.py` (`row6_of`, `database_hosts_from_kea6`, `read6`, `taken6`), `jen/services/kea_store/host6_writes.py` (`kea_add6`, `kea_update6`, `kea_delete6`, `config_add6`, `config_replace6`, `config_delete6`, `edited6`), `jen/services/kea_store/model.py` (`holds6`, `reservation_key6`, `parse_reservation_key6`).
**Tests.**
- `tests/test_q277_host6.py::TestTheKey`
- `tests/test_q277_host6.py::TestARow`
- `tests/test_q277_host6.py::TestTheDoorAsksKeaDhcp6`
- `tests/test_q277_host6.py::TestAReadThatCouldNotBeMadeIsNeverAnEmptyAnswer`
- `tests/test_q277_host6.py::TestTheScope`
- `tests/test_q277_host6.py::TestTaken`
- `tests/test_q277_host6.py::TestWritesToTheDatabase`
- `tests/test_q277_host6.py::TestWritesToTheConfigurationFile`
- `tests/test_q277_host6.py::TestOnlyTheseModulesSendAReservationCommandToDhcp6`
- `tests/test_q277_engine.py::TestWhichEngine`
- `tests/test_q277_engine.py::TestBothEnginesGiveTheSameRows`
- `tests/test_q277_engine.py::TestTheConfigurationFileBesideTheTable`
- `tests/test_q277_engine.py::TestANoteOfAnIpv6Reservation`
- `tests/test_q277_page.py::TestTheList`
- `tests/test_q277_page.py::TestAdd`
- `tests/test_q277_page.py::TestEdit`
- `tests/test_q277_page.py::TestDelete`
- `tests/test_q277_page.py::TestBulkDelete`
- `tests/test_q277_page.py::TestExport`
- `tests/test_q277_page.py::TestImport`
- `tests/kea_compat/test_reservations6.py::TestJenListsWhatKeaHolds`
- `tests/kea_compat/test_reservations6.py::TestThePageWalk`
- `tests/kea_compat/test_reservations6.py::TestWrites`
- `tests/test_q279_api6.py::TestReservations6`
- `tests/test_q279_api6.py::TestCreate`
- `tests/test_q279_api6.py::TestDelete`

### KEASTORE-031 - A reader of IPv6 reservations that counts, filters, stores or decides answers for kea-dhcp6's configuration file
**Rule.** `kea_store.reservations6` and `reservation6_page` return the rows with `config_read`: on an install whose hosts rows come from `[kea6_db]`, the reservations of kea-dhcp6's configuration FILE
are asked of kea-dhcp6 and may be missing (`CONFIG6_NOT_SHOWN`). A page that only LISTS may show Kea's tables alone and must print that sentence. Every other reader must not take a partial reading
for the whole: a caller in `jen/` or `plugins/` either passes `whole=True` (asked of kea-dhcp6 now; raises when it does not answer: anything that leaves Jen or decides a write), or `complete=True`
(the reading the door already has, a few seconds old at most; raises the kept refusal and asks nothing again: a count, a filter, a stored figure, and the REST list of reservations (`GET /api/v1/reservations6`), which refuses a partial list exactly as `whole=True` does and answers from a reading at most `CONFIG_TTL` seconds old), or keeps the answer and reads its `config_read` or
`config_sentence`. `reservation6_counts`, `reserved6_clients` and `reservation6_by_key` are complete by construction. A count that was not read is `None` with the sentence, never the number of the
rows that happened to be read; a single edit or delete reads fresh and whole before it decides.
**Established.** Q278 (the pass on 7.4.0-beta.1, row BZ10, its one P1: with kea-dhcp6 stopped the dashboard cards, `/metrics`, the history snapshot, the Reserved filter and Search counted the
database's rows alone, and the Investigation page said "No IPv6 reservation." for a client reserved in the file).
**Enforced at.** `jen/services/kea_store/__init__.py` (`_all_rows6`, `reservations6`, `reservation6_counts`, `reserved6_clients`, `reservation6_by_key`, `config6_reservations_unread`), `jen/services/client_subject.py` (`load_reservations6`, `reservations6_unread`), `templates/client.html` (the no-match card prints `subject.reservations6_not_read`, the found-client branch never says "No IPv6 reservation." beside it). (Q279) The whole-tree rule judges the VALUE of `complete=` and `whole=` (the literal `True`) and a reader that takes the rows without one is on the test's reviewed list with its reason.
**Tests.**
- `tests/test_q278_door.py::TestEveryReaderOfIpv6ReservationsAnswersForTheFile`
- `tests/test_q279_b_rows.py::TestInvestigationSaysTheFileWasNotRead`
- `tests/test_q278_door.py::TestAPartialReadingIsListedAndNeverCounted`
- `tests/test_q278_door.py::TestTheInvestigationPageSaysHowMuchItRead`
- `tests/test_q279_api6.py::TestAReadThatCouldNotBeMade`

### KEASTORE-032 - The use of an IPv6 pool is a figure only where the pool is finite and its leases were read
**Rule.** `pools6.capacity6` gives a subnet's address pools and its delegated-prefix pools a size only when every pool of that kind parsed and the
total is at most `pools6.FINITE_MAX` (1,048,576 addresses or delegated prefixes); anything larger, and a pool Jen could not parse, is `None`: no
bar, no percentage, no threshold alert, no sample on `/metrics`, a NULL in `lease6_history`. `kea_store.pool6_use` returns finite subnets only and
raises the store's refusal when the leases or kea-dhcp6's configuration could not be read: a use that was not read is never a zero, an alert pass
that could not read changes no state and sends nothing, and a snapshot row keeps NULL in the four pool columns. A lease counts toward a pool only
when its address, or its delegated prefix, lies inside a pool of that subnet.
**Established.** Q278 (IPv6 monitoring: a /64 pool has 2^64 addresses, and a percentage of it reads 0.0 whatever is leased).
**Enforced at.** `jen/services/pools6.py` (`capacity6`, `use6`, `percent`), `jen/services/kea_store/__init__.py` (`pool6_capacities`, `pool6_use`), `jen/services/alerts.py` (`check_pool_alerts6`, `take_lease6_snapshot`), `jen/services/ipv6_cards.py` (`read_pool_use`).
**Tests.**
- `tests/test_pools6.py::TestWhatIsFinite`
- `tests/test_pools6.py::TestWhatConsumesAPool`
- `tests/test_q278_door.py::TestThePoolsOfKeaDhcp6`
- `tests/test_q278_alerts.py::TestARefusedReadChangesNothing`
- `tests/test_q278_alerts.py::TestTheSnapshotStoresThePools`
- `tests/test_q278_health_dash.py::TestCardsCarryPoolUse`
- `tests/test_q278_health_dash.py::TestMetrics`

### RBAC-006 - An alert about an IPv6 subnet reaches a scoped channel only through the paired IPv4 subnet
**Rule.** A channel's subnet scope is a list of IPv4 subnet ids. An alert about an IPv6 subnet (pool use, a new IPv6 lease) is sent with the id of
the IPv4 subnet that IPv6 subnet is paired with (`access.paired_v4_id`) and `scoped=True`: a channel with a scope hears it only when that id is in
its scope, and an IPv6 subnet with no pair is heard by channels with no scope only. An IPv6 subnet id is never compared with a channel's IPv4 ids
(the two are separate numbering spaces), and "no id" never means "every channel" for an alert that has a subject subnet.
**Established.** Q278 (IPv6 alerts; decision D5 of the maintainer, 2026-12-18).
**Enforced at.** `jen/services/alerts.py` (`_channel_scope6`, `send_alert`).
**Tests.**
- `tests/test_q278_alerts.py::TestWhichChannelsHearAnIpv6Subnet`
- `tests/test_q279_api6.py::TestAKeyReachesIpv6OnlyThroughThePair`

### RBAC-007 - An API key reaches an IPv6 subnet through the IPv4 subnet it is paired with, or by the IPv6 subnet's own id
**Rule.** An API key has two lists: `subnet_access`, a list of IPv4 subnet ids, and (from Q280) `subnet6_access`, a list of IPv6 subnet ids. What a key may be answered about in IPv6 is `access.scope6_for_key(key)`: the IPv6 subnets `subnet6_visible` allows for it, which are
every IPv6 subnet for a key with every subnet and otherwise those whose paired IPv4 subnet id is in the key's IPv4 list and those whose own id is in the key's IPv6 list. An IPv6 subnet with neither, and kea-dhcp6's global reservations (subnet 0,
`scope6_for_key(key, with_global=True)`, which no list can give), are for a key with every subnet only. An IPv6 subnet id is never compared with the key's IPv4 ids (the two are separate numbering spaces), NULL, `[]` and a stored list that
cannot be read are no subnet (`api_auth.key_subnet6_ids`, on the one reader `user.read_subnet_scope`), a key is given only IPv6 subnets its creator can see (`accessible_subnet6_map()`), and an IPv6 subnet, lease or reservation the key may not see is answered as one that does not exist (RBAC-002): the `subnet` filter of a list names no subnet, an object is a 404.
Every IPv6 route of the REST API reads through the door with that scope, and answers 404 while IPv6 is off, after the key is checked.
**Established.** Q279 (the REST API's IPv6 routes, 7.4.0-beta.2).
**Enforced at.** `jen/services/access.py` (`subnet6_map_for_key`, `scope6_for_key`), `jen/routes/api.py` (`api_v1_subnets6`, `api_v1_leases6`, `api_v1_leases6_by_duid`, `api_v1_reservations6`, `api_v1_reservation6_create`, `api_v1_reservation6_delete_by_key`).
**Tests.**
- `tests/test_q279_api6.py::TestAKeyReachesIpv6OnlyThroughThePair`
- `tests/test_q279_api6.py::TestIpv6Off`
- `tests/test_q279_api6.py::TestCreate`
- `tests/test_q279_api6.py::TestDelete`
- `tests/test_q280_scope6_api.py::TestAnApiKey`
- `tests/test_q280_scope6.py::TestTheApiKeysPage`

### RBAC-008 - An IPv6 subnet is visible to an account through its pair or by its own id, and nowhere else
**Rule.** An IPv6 subnet is visible to a caller who has every subnet, or whose IPv4 list holds the IPv4 subnet it is paired with, or whose own IPv6 list (`users.subnet6_access`, `api_keys.subnet6_access`, migration 46) holds its id: ONE rule,
`access.subnet6_visible(subnet6_id, v4_ids, *, all_subnets, own6_ids)`. NULL, `[]` and a stored value that cannot be read are no IPv6 subnet (`user.read_subnet_scope`); NULL is never every subnet (that is `subnet_access` NULL); subnet 0, kea-dhcp6's global
reservations, is in no list and is for an account with every subnet only (the same for kea-dhcp4's: RBAC-012); an upgrade changes nobody's view because every stored list is NULL. The own ids travel to the Flask-free services in one value, `access.CallerSubnets` (`access.session_subnets()`), and
every copy of it keeps the type (`client_subject._ids_as_given`): a plain `set(...)` of it is the pair rule alone, which is never wider. The own list is set only by the Users page and the API keys page (`users._subnet6_access_from_form`, `scope6_form`), an unknown
id refuses the form whole, a single sign-on account keeps the list as stored, and a page that does not offer the list (IPv6 off, no IPv6 subnet) neither shows nor changes a stored one. Alert channels and the three plugins judge IPv6 through the pair only (RBAC-006).
**Established.** Q280 (decisions D3 to D5).
**Enforced at.** `jen/services/access.py` (`subnet6_visible`, `CallerSubnets`, `session_subnets`, `can_access_subnet6`, `accessible_subnet6_map`, `subnet6_map_for_key`); the column is named by no other reader (`tests/test_ipv6_access.py`).
**Tests.**
- `tests/test_q280_rule.py::TestTheRule`
- `tests/test_q280_rule.py::TestACallerSubnetsValueCarriesTheOwnList`
- `tests/test_q280_rule.py::TestTheReadersOfAStoredList`
- `tests/test_q280_rule.py::TestAuthorizeKeepsTheOwnList`
- `tests/test_q280_scope6.py::TestASessionAccount`
- `tests/test_q280_scope6.py::TestTheUsersPage`
- `tests/test_q280_scope6.py::TestTheAccountIsLoaded`
- `tests/test_ipv6_access.py::TestTheSourceHoldsTheRuleInOnePlace`
- `tests/test_migrations.py::TestMigration46Subnet6Access`

### RBAC-009 - A change to Kea that no single subnet owns needs a caller with every subnet
**Rule.** A route that reaches the Kea change set (`kea_changeset.apply_change`, through `_apply_dhcp4_change`, `_apply_dhcp6_change`, `_apply_d2_change`, `_save_ddns4` or `_save_ddns6`) is one of three things: superadmin only, or it asks `current_user.all_subnets` before the
first call that reaches the change set (the global DDNS naming of both families, D2's domains and TSIG keys, the global and shared-network options, the classes, a shared network, adding a subnet), or it is one subnet's own change and asks `assert_subnet_access`,
`assert_subnet6_access` or `can_access_subnet` first. An `admin` with some subnets is none of the first two. The refusal is a flash with a sentence and a redirect back, nothing read from Kea, nothing written, no audit row; the GET of a tab that holds such a
setting draws it read-only (every value, the same sentence, no control that changes anything). A view that is on none of the three lists fails `tests/test_q282_global_writes.py`, which walks EVERY module of `jen/routes/` with `ast`.
**Established.** Q282 (row EB of the pass on Q281: an admin limited to one subnet saved kea-dhcp6's global DDNS naming, and kea-dhcp4's, and D2's file, on every server).
**Enforced at.** `jen/routes/ddns.py` (`ddns_naming_save`, `_d2_refused` and the four D2 routes, `_naming_tab_context`, `_d2config_tab_context`); the walk is `tests/test_q282_global_writes.py`.
**Tests.**
- `tests/test_q282_global_writes.py::TestEveryWriterAsksWhichSubnets`
- `tests/test_q282_global_writes.py::TestTheWalkSeesWhatItShouldNotLetThrough`
- `tests/test_q282_ddns_access.py::TestTheNamingSave`
- `tests/test_q282_ddns_access.py::TestTheD2Routes`
- `tests/test_q282_ddns_access.py::TestTheTabsAreReadOnly`

### RBAC-010 - A Problems row about a DHCPv6 client is shown and counted only for an account that may see its IPv6 subnet
**Rule.** `client_problems.duid` says which family a row is about (NULL: DHCPv4; a string: DHCPv6), and a row's `subnet_id` is a subnet id of THAT family. Every reader of the table takes its
subnet filter from `client_problems.scope_clause`: DHCPv4 rows are judged on the caller's IPv4 subnets, DHCPv6 rows on the IPv6 subnets the caller may see (`accessible_subnet6_map`: paired with
one of its IPv4 subnets, or given by its own id), and an IPv6 subnet id is never compared with an IPv4 list. A hidden DHCPv6 row is not listed, not counted in the page's kind counts and not in
the dashboard widget's total, counts or top clients; a DHCPv6 row with no subnet is for callers with every subnet; while IPv6 is off no DHCPv6 row is shown to anyone. The alert for a DHCPv6 client
is sent with the paired IPv4 subnet's id (RBAC-006), never with the IPv6 subnet's own. A DHCPv6 client is keyed by its DUID: two DUIDs are two rows, whatever their MAC column holds.
**Established.** Q283 (D18: the Problems inbox for IPv6; migration 47).
**Enforced at.** `jen/services/client_problems.py` (`scope_clause`, `fetch_open`'s two callers `widget` and `jen/routes/problems.py::problems_page`, `_send_alert`); migration 47 (`uq_client_problem_duid`).
**Tests.**
- `tests/test_q283_problems6.py::TestWhoSeesADhcp6Row`
- `tests/test_q283_problems6.py::TestWithIpv6OffNoDhcp6RowIsShown`
- `tests/test_q283_problems6.py::TestTheScopeClause`
- `tests/test_q283_problems6.py::TestTheWholeTree::test_every_reader_of_the_table_passes_the_scope_clause`
- `tests/test_q283_problems6.py::TestTheWholeTree::test_every_statement_that_names_a_client_names_both_of_its_columns`
- `tests/test_q283_problems6.py::TestTheAlertForADhcp6Client`
- `tests/test_migrations.py::TestMigration47ClientProblemsIpv6`

### RBAC-011 - A DHCPv6 client in a subnet the account cannot see reads as a client nobody has seen
**Rule.** Explain's DHCPv6 evaluation is given only for a client in an IPv6 subnet the account may see (RBAC-008). For a client anywhere else the answer is, word for word, the answer for a DUID
Jen has never seen: no evaluation, no subnet name, no reservation, no difference a caller could read the client's existence from. A subnet chosen by hand that is not the account's is refused in the
words of a subnet that does not exist. And an evaluation that IS given holds nothing of a subnet the account may not see (Q284): the engine takes `visible` (None for every subnet, else the ids of
the IPv6 subnets the caller may see; a keyword with no default, in `explain6` and in `explain_context.run6`), reads no reservation, pool, count, id or prefix of a subnet outside it, and names a
sibling outside it only as "a subnet you cannot see". The route works `visible` out once, with `subnet6_visible`; the pool count (`pool_used6`) and the read of the
reservations of other clients (`reservations6_of`) take the same set. A reservation in a hidden subnet, the address of a lease in one and the holder of an address in one are each a client nobody
has seen. Q285 (IE, the P1 of the pass on Q284): a GLOBAL reservation (no subnet id) is for a caller with every subnet only, in the route, in `reservations6_of` and in `_config_rows`; a limited
caller reads the same words for a client that has one and for a client that has none, where global reservations are in force no free count is made over them, and beside a sibling it cannot
see the page does not state that the client is UNKNOWN. `pool_used6` and `reservations6_of` take the scope with no default.
**Established.** Q283 (D16: Explain for a DHCPv6 client); Q284 (the engine's own scope, after a reservation and the pools of a hidden sibling of a shared network were shown to three limited accounts).
**Enforced at.** `jen/services/dhcp_explain6.py` (`explain6(visible=)`, `_shown`, `_config_rows`, `match_reservation`, `select_subnet6`), `jen/services/explain_context.py` (`run6`, `pool_used6`,
`reservations6_of`), `jen/routes/explain.py` (the DHCPv6 branch of the Explain route: `visible_ids`), `jen/services/access.py` (`subnet6_visible`).
**Tests.**
- `tests/test_q283_explain6_routes.py::TestTheScopeOfADhcpv6Evaluation`
- `tests/test_q284_explain6.py::TestNothingOfASubnetTheCallerCannotSeeEntersAResult`
- `tests/test_q284_explain6.py::TestEveryCallerOfTheEnginePassesVisible`
- `tests/test_q284_explain6_routes.py::TestASiblingSubnetTheAccountCannotSee`
- `tests/test_q284_explain6_routes.py::TestTheThreeScopeLinesOfTheRoute`
- `tests/test_q285_explain6.py::TestALimitedCallerAndTheGlobalReservations`

### RBAC-012 - The holder of a global reservation is given only to a caller with every subnet, on every page and at every read
**Rule.** A reservation with no subnet (subnet id 0), of either family, gives its holder (name, identifier, address) to no caller who does not have every subnet. A plugin's caller gets the address only, `withheld`; a job with no request reads everything and says so (`EVERY_SUBNET`), or reads for a limited audience (`SOME_SUBNETS`). Explain, the Investigation page, global search and the Timeline answer a limited account or key as they answer for a client nobody knows, and Explain says that a global reservation it does not read can change the result. A new reader of reservations takes its rows through `authorize` or `jen.plugin_api`.
**Established.** Q286 (JA, the P1 of the pass on Q285: IPAM Lite 1.10.0 showed them). Q288 (MX: the three IPv4 pages showed them since Q91).
**Enforced at.** `jen/services/plugin_store.py` (`_holder_is_withheld`, `reservations4`, `reservations6`); `jen/plugin_api.py`; `jen/services/client_subject.py` (`authorize`, `macs_for_hostname`); `jen/routes/explain.py`; `jen/services/dhcp_explain.py`; `plugins/ipam/plugin.py`.
**Tests.**
- `tests/test_q286_ipam.py::TestTheHolderOfAGlobalReservation`
- `tests/test_q288_r_mx.py::TestALimitedCallerReadsNoGlobalHolder`
- `tests/test_q288_r_mx.py::TestTheEngineSaysWhatItDidNotRead`

### RBAC-013 - An address the caller may not see answers as an address nobody holds
**Rule.** The Investigation page and the Timeline judge the address that was typed as well as the client: a hidden subnet's address, or a global reservation's, answers exactly as an address nobody holds, whatever else of the same client the caller may see.
**Established.** Q286 (KN of the pass on Q285).
**Enforced at.** `jen/services/client_subject.py` (`authorize`, `_holds_typed_address`), `jen/services/timeline.py` (`build_timeline`).
**Tests.**
- `tests/test_q286_e.py::TestKNAHiddenAddressAnswersAsNobodys`
- `tests/test_q288_r_mx.py::TestALimitedCallerReadsNoGlobalHolder`

### RBAC-014 - Neither Explain engine reads a sibling subnet or a shared network outside the caller's subnets
**Rule.** Not its guard, prefix, relay, reservations or flags: a typed relay or interface-id that leads only to hidden subnets answers the one sentence for no visible subnet, and a relay address that may reach a hidden sibling is "cannot tell", never "not selected". The DHCPv6 side of this rule is RBAC-011; this entry adds DHCPv4 and the typed inputs.
**Established.** Q286 (KQ of the pass on Q285; the first half of Q285's IG).
**Enforced at.** `jen/services/dhcp_explain.py` (`explain(visible=)`), `jen/services/dhcp_explain6.py` (`select_subnet6`), `jen/services/explain_context.py` (`run`, `_global_in_force`).
**Tests.**
- `tests/test_q286_e.py::TestKQDhcp4ExplainReadsNoHiddenSibling`
- `tests/test_q286_e.py::TestKQAHiddenNetworksGlobalFlagDoesNotShow`
- `tests/test_q286_e.py::TestKQWhatIsTypedForDhcp6LeadsNowhereAlike`
- `tests/test_q286_e.py::TestKHTheFiltersForALimitedAccountOneAtATime`
- `tests/test_q288_r_mt.py::TestAGuessedInterfaceIdSaysNothing`

### RBAC-015 - A deleted subnet's id leaves every store that would give it, or what was under it, to the next subnet with the id
**Rule.** The delete takes the id out of `subnet_access` or `subnet6_access` of every account and key. For an IPv4 subnet it also unpairs every `[subnets6]` entry paired with it, takes it out of every alert channel's scope, leaves devices and events with no subnet, and deletes its DHCPv4 client problems and its note. It names, and does not rewrite, the groups of `[oidc] subnet_map` that list it. A NULL list (every subnet) is never touched, an emptied list is `[]` and never NULL, and a value that cannot be read is left as it is. The IPv4 delete confirmation says when the subnet's note goes with it, and a delete Kea refuses removes none of these. A pairing with the deleted IPv4 id still waiting in an IPv6 change's owed list is cleared too, so a later settlement does not write it back into `[subnets6]`.
**Established.** Q286 (JB, JEN-QA-017). Q288 (LL).
**Enforced at.** `jen/services/access.py` (`drop_subnet_from_grants`, `forget_subnet4`); `jen/services/kea_changeset.py` (`unpair_owed`); the two delete routes of `jen/routes/subnets.py`; `jen/services/setup_wizard.py` (`save_subnets`).
**Tests.**
- `tests/test_q286_import_plans.py::TestAGrantLeavesWithItsSubnet`
- `tests/test_q288_r_ll.py::TestTheNewSubnetWithTheOldIdIsGivenToNobody`
- `tests/test_q288_r_ll.py::TestJensOwnRowsOfTheDeletedSubnet`
- `tests/test_q288_r_ll.py::TestTheSetupWizardsRemovalIsTheSameDelete`
- `tests/test_q288_j1_subnet_delete.py::TestTheConfirmationSaysWhatGoesWithTheSubnet`
- `tests/test_q288_j1_subnet_delete.py::TestADeleteKeaRefusesRemovesNothing`
- `tests/test_q288_j2_owed.py::TestASettlementAfterTheIPv4SubnetWasDeleted`

### EXPLAIN-001 - Explain for a DHCPv6 client is definite only where the rule was measured against kea-dhcp6
**Rule.** An answer `explain6` gives as certain (a reserved address, a lease kept, one pool, a status, an option's value, a lifetime, "Kea drops the packet") is one a real kea-dhcp6 3.0.5, 3.2.1 and
3.3.4 gave for the same packet, configuration and leases. Where Kea's choice was not checked the result says so and names no winner: two reservations that match in different places, which of
several open pools gives the lease, two classes setting one option when one of them is not a class of the first step, a class Kea makes itself with no class list of Kea's, an interface-id with no
link-address Kea uses, `early-global-reservations-lookup`, `reservations-out-of-pool` over a reserved address inside a pool. A lease is "kept" only while its address is not reserved for another
client, is inside a pool and that pool still lets the client in; a free count leaves out declined addresses and addresses reserved for other clients, or is not printed; leases or reservations that
could not be read are "cannot tell", never "none". A new definite answer comes with its measured case in `tests/vectors/q284_explain6.json` or `tests/vectors/q285_explain6.json`.
Q285 (reader E's 33 further configurations, 81 clients on each version): the relay's option 79 is read before the MAC inside the DUID; an address the client keeps or has reserved gets the
options of the pool it lies in and the lifetimes of the subnet it lies in (a lease kept in a sibling subnet keeps the selected subnet's own options); a reserved address that is declined is not
handed out; a reservation that assigns DROP drops, with no class DROP configured; a reservation under an identifier type that is not enabled is another client's for the count. Said and not
answered: a reservation in a sibling subnet with reservation flags or a class guard of its own, a DUID of a hardware type other than Ethernet beside hw-address reservations, the flex-id hook's
`replace-client-id`, a class lifetime beside a kept lease, an additional class's lifetime or options. A free count is not printed over reservations that were not read, and the Answer card says
when its subnet is not the one Kea selects (both families).
**Established.** Q284 (after the pass on 7.4.0-beta.3 measured 79 of 142 answers that disagreed with Kea). Q285 (the pass on Q284, IF, IL, IU: 54 of 162 answers on configurations nobody had measured).
**Enforced at.** `jen/services/dhcp_explain6.py` (`_ia_answer`, `_lease_kept`, `_pool_rows`, `count_pool`, `match_reservation`, `member_state`, `select_subnet6`, `explain6`).
**Tests.**
- `tests/test_q284_explain6.py::TestNoDefiniteAnswerDisagreesWithARealKeaDhcp6`
- `tests/test_q284_explain6.py::TestWouldKeepItsCurrentAddress`
- `tests/test_q284_explain6.py::TestTheFreeCountOfAPool`
- `tests/test_q284_explain6.py::TestWhatJenDidNotCheckIsSaid`
- `tests/test_q284_explain6.py::TestAGuardClassKeaMakesItself`
- `tests/test_q284_explain6.py::TestLeasesThatCouldNotBeRead`
- `tests/test_q284_explain6_routes.py::TestWhatCouldNotBeReadIsNotNothing`
- `tests/test_q285_explain6.py::TestNoDefiniteAnswerDisagreesWithARealKeaDhcp6OnThirtyThreeMoreConfigurations`
- `tests/test_q285_explain6.py::TestTheRulesThatBecameDefinite`
- `tests/test_q285_explain6.py::TestTheKindsNobodyMeasuredSayWhatJenDidNotCheck`
- `tests/test_q285_explain6.py::TestNoCountIsMadeFromReservationsThatWereNotRead`
- `tests/test_q285_explain6.py::TestASubnetWhoseGuardKeepsTheClientOutGivesNoAddress`
- `tests/test_q285_holes.py::TestAKeptLeaseIsKeptOnlyWhenJenCanTell`
- `tests/test_q285_holes.py::TestWhatCountPoolCounts`

### EXPLAIN-002 - A reservation's text option is read by the rule of where it is held
**Rule.** Kea unescapes a text option of its configuration file and not one of a hosts database, which it also cuts at the first comma. Explain and the list of affected reservations read a database row by the database's rule and a file row by the file's.
**Established.** Q286 (JV, JEN-QA-020: Explain showed the right text for a reservation whose client got the wrong one).
**Enforced at.** `jen/services/dhcp_options.py` (`database_text`, `database_differs`), `jen/services/client_subject.py` (`FileOptions`), `jen/services/dhcp_explain.py`, the route `/tools/explain/reservation-text`.
**Tests.**
- `tests/test_q286_e.py::TestJVADatabaseHostsOptionIsReadByTheDatabasesRule`
- `tests/test_q286_e.py::TestJVTheSuperadminsList`
- `tests/test_q286_merge.py::test_JV_explain_reads_a_reservations_text_by_where_it_is_held`
- `tests/test_q288_r_mutations.py::TestADatabaseTextWithABackslashAndNoComma`
- `tests/test_q288_r_lp.py::TestTheOptionsSpaceIsRead`

### INV-023 - A client's trace reads its own family's lines, by that family's key
**Rule.** A DHCPv4 trace is made of kea-dhcp4 lines only and a DHCPv6 trace of kea-dhcp6 lines only, wherever the two daemons' lines meet in one file (the bracket
`[kea-dhcp4.` / `[kea-dhcp6.` and the id prefix tell them apart; a multi-line message's continuation lines belong to the header before them, never across the next daemon's header).
A DHCPv6 client is keyed by its DUID (one packet: DUID plus `tid`), never by the hardware address in the label, which kea-dhcp6 3.0.5 and 3.2.1 never print on a labeled line.
A refusal the log level cannot show is said so, never shown as a clean exchange. The DHCPv6 trace is subject to the IPv4 trace's rule (every subnet; `authorize(rule="unrestricted")`).
The Problems sweep reads the same way: its DHCPv6 events come from `kea_log_trace6.problem_events6`, one per DUID and `tid`, and a kea-dhcp4 line is never one of them.
**Established.** Q282 (R6, the IPv4 half), Q283 (the twin and the DUID key; the sweep).
**Enforced at.** `jen/services/kea_log_trace.py::_LINE_RE` (DHCP4_ only), `jen/services/kea_log_trace6.py` (`_LINE_RE6`, `_read`, `parse_lines6`, `group_packets6`, `problem_events6`), `jen/routes/trace.py::trace_page`.
**Tests.**
- `tests/test_q282_ddns_pure.py::TestTheIpv4TraceReadsKeaDhcp4Only`
- `tests/test_q283_trace6_pure.py::TestTheTwoDaemonsShareOneFile`
- `tests/test_q283_trace6_pure.py::TestTheClientIsKeyedByItsDuid::test_the_mac_is_never_the_key`
- `tests/test_q283_trace6_pure.py::TestARefusalIsNotShownAsACleanExchange`
- `tests/test_q283_trace6_pure.py::TestEveryMeasuredIdIsClassified`
- `tests/test_q283_trace6_route.py::TestWhoMayReadTheDhcp6Trace`
- `tests/test_q283_problems6.py::TestWhatKeaDhcp6sLogNamesAClientFor`

### INV-029 - A line of Kea's log is Kea's only where its process id fits the daemon's own runs; a line from the future is never the ordinary watermark, and an event only within the band
**Rule.** At DEBUG Kea prints text a client chose (a vendor class on 3.0.5 and 3.2.1, the text of a status-code option in the packet dump of every version) as the client sent it, line feed
included, so a client can write a whole line with the shape of a log line that names a different client. Every reader of Kea's log takes its lines through `kea_log_trace.own_lines`:
per daemon, the headers judged are the ones a reader of that daemon takes (any bracket, whatever logger it names: Q285, HI), and since one daemon is one process at a time its headers' process ids
are runs that never come back: the daemon's own headers are the largest set of judged headers of which that is true (`_kept`), and every other judged header is not Kea's. Until Q285 the LAST
header named the running process, so one forged last line made every real line of the window "not Kea's" (HH). What the rule cannot see is written in `not_keas_own`: a forged header at the very
start or end of the window with an id no other line carries, forged headers that outnumber the daemon's own, and a client that knows the daemon's process id (measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4: a reload keeps the id, a restart by SIGTERM or SIGKILL appends to the same file with a new id
and the old one never returns, a rotated file continues the id; the recorded logs are `tests/vectors/q284_pid/`). A line refused is kept, quoted (`> `), as a continuation line of the packet
that carried it. The rule knows a process by its id alone: a line forged WITH the daemon's id passes, a log pattern with no id cannot be judged, and so the Trace and Problems pages say that at
DEBUG a line carries text the client chose. A header whose timestamp is no date is no event. A line dated later than Jen's own clock (UTC) plus the host's measured offset (zero while none is measured)
plus 300 s never becomes the ordinary watermark of the Problems sweep; a stored watermark later than the top of the band is read as none, and so is one past that limit when no offset had ever been measured.
A stored watermark is kept with the offset it was written under; after a step back it moves by the difference and counted events are told by identity (`client_problems_seen[6]`). Since Q285 (HG) such a line is an event dated NOW when it is no more than fifteen hours beyond that limit (`AHEAD_BAND_S`: a host whose clock
runs ahead is a real host). Since Q286 (JL, JM) there is one watermark per log: the line is remembered by its identity
(`client_problems_ahead:<server id>`, `client_problems_ahead6:<server id>`) so it is counted once, it never moves the watermark, and it is
forgotten when the watermark passes it or it leaves the tail; a first read with nothing at or before the limit still writes a watermark, so the
next read can alert. A line beyond the band is no event and is counted.
**Established.** Q284 (rows FF and FH of the pass on Q283: a forged line shown as Kea's by Trace, Problems and Explain; a line of year 2999 ended the inbox for that log; a date that is none answered 500). Q286 (the pass on Q285: JL and JM, a host ahead counted twice or never alerting; KI, a header naming another Kea program is not this daemon's line for Explain's readers either). Q288 (LY, a clock that steps back; MC, the mark bound while the offset is only assumed).
**Enforced at.** `jen/services/kea_log_trace.py` (`not_keas_own`, `own_lines`, `_parse_ts` in `parse_lines`, `newest_ts`, `count_after`), `jen/services/kea_log_trace6.py::_read`,
`jen/services/kea_log_inputs.py` (the five readers), `jen/services/client_problems.py` (`future_limit`, `collect`, `sweep`).
**Tests.**
- `tests/test_q284_log_lines.py::TestTheProcessIdRuleOnHonestLogs`
- `tests/test_q284_log_lines.py::TestTheProcessIdRuleOnForgedLines`
- `tests/test_q284_log_lines.py::TestEveryReaderOfKeasLogGoesThroughTheRule::test_whole_tree`
- `tests/test_q284_log_lines.py::TestAnUnreadableTimestampIsNoEvent`
- `tests/test_q284_log_lines.py::TestTheFutureBound`
- `tests/test_q284_trace_problems.py::TestALineFromTheFutureIsNeverTheWatermark`
- `tests/test_q284_trace_problems.py::TestTraceOnALineWhoseTimestampIsNoDate`
- `tests/test_q285_log_lines.py::TestTheJudgeTakesWhatTheReadersTake`
- `tests/test_q285_log_lines.py::TestTheRunningProcessIsNotTheLastHeader`
- `tests/test_q285_clock.py::TestPureTheBandAndTheBound`
- `tests/test_q285_clock.py::TestAHostWhoseClockIsAhead`
- `tests/test_q286_problems.py::TestAHostAheadCountsEachRefusalOnce`
- `tests/test_q286_problems.py::TestPureAnotherProgramsHeaderIsNotThisDaemons`
- `tests/test_q288_d_clock.py::TestTheClockTable`
- `tests/test_q288_d_clock.py::TestAnUpgradedMark`
- `tests/test_q288_d_clock.py::TestTheRecordKeptWithTheMark::test_INV029_a_stored_mark_is_honored_past_the_limit`

### KEASTORE-033 - A DUID is linked to a device from what kea-dhcp6 captured or by hand, and only for a DUID the caller can see
**Rule.** `device_duids` holds which device a DUID belongs to. A row is written in two ways only: `device_duids.learn`, from a lease on which
kea-dhcp6 itself recorded the hardware address beside the DUID, for a MAC that is already a row of `devices` (source `captured`); and
`device_duids.link`, by an administrator (source `manual`, which a later capture never changes). A hardware address Jen reads out of a DUID-LL or
DUID-LLT is OFFERED on the page and never written without that action. The two routes act only on a DUID of which the door, asked with the caller's
own scope, shows a current lease; a DUID the caller cannot see is answered with the sentence for one that does not exist, and a link that outlived
every lease of its DUID is removed only by an account that has every subnet. A link that names a device the caller may not touch is neither removed nor
re-pointed by that caller: Link and Unlink ask the one function `_link_the_caller_may_change`, and both answer with the sentence for a MAC that is no device (Q279).
**Established.** Q278 (IPv6 monitoring; decision D3 of the maintainer, 2026-12-18).
**Enforced at.** `jen/services/device_duids.py` (`learn`, `link`, `unlink`, `learn_from_leases`), `jen/routes/devices.py` (`_duid_problem`, `_link_the_caller_may_change`, `link_duid`, `unlink_duid`).
**Tests.**
- `tests/test_q278_devices.py::TestLearnLinkUnlink`
- `tests/test_q278_devices.py::TestTheAlertCycleLearns`
- `tests/test_q278_devices.py::TestTheRoutes`
- `tests/test_q278_devices.py::TestRestrictedAccounts`
- `tests/test_q279_b_rows.py::TestLinkMakesTheCheckUnlinkMakes`

### KEASTORE-034 - A plugin's IPv6 read answers every lease or reservation kea-dhcp6 has, or raises; IPv6 off is a raise, never an empty list
**Rule.** `plugin_api.leases6`, `leases6_of_subnet`, `leases6_of_duid` and `reservations6` read through the door with `Scope.ALL` (a plugin judges each row with
`can_access_subnet6`), catch nothing, and raise `StoreUnavailable` for a read that could not be made: kea-dhcp6 silent, a hook not loaded, an answer Jen cannot read. `reservations6` asks
for `whole=True`, so a file part that could not be read is a raise on both engines and the database's rows alone are never given as all of them; a copy in the database that the file
shadows is left out, a reservation in kea-dhcp6's global scope has `subnet_id` None, and an IPv6 subnet id is judged as one (`can_access_subnet6`, never `can_access_subnet`). A row's
`mac_hex` is a hardware address kea-dhcp6 CAPTURED and is "" for a lease that only has a DUID-LL or DUID-LLT from which one could be read. While IPv6 is off in Jen each of the four raises
`StoreUnavailable("IPv6 is off in Jen.")` before anything is asked, so a plugin that removes what its source no longer holds cannot read the switch as "none"; `ipv6_enabled()` is the question
a plugin asks first. A spelling of a DUID that is not hex answers `[]` (and raises while IPv6 is off). `subnet6_map()` is a copy of what is configured, and the API version stays 3.
**Established.** Q279 (IPv6 for plugins, Q-e of 7.4.0).
**Enforced at.** `jen/services/plugin_store.py` (`_ipv6_or_raise`, `leases6`, `leases6_of_subnet`, `leases6_of_duid`, `reservations6`, `subnet6_map`, `subnet6_for_ip`, `ipv6_enabled`); `jen/plugin_api.py` (`__all__`).
**Tests.**
- `tests/test_q279_plugin_reads.py::TestTheLeaseRowsOnKeasDatabase`
- `tests/test_q279_plugin_reads.py::TestTheLeaseRowsFromKeaDhcp6`
- `tests/test_q279_plugin_reads.py::TestBothEnginesGiveTheSameLeaseRows`
- `tests/test_q279_plugin_reads.py::TestTheReservationRows`
- `tests/test_q279_plugin_reads.py::TestBothEnginesGiveTheSameReservations`
- `tests/test_q279_plugin_reads.py::TestAReadThatCouldNotBeMadeRaises`
- `tests/test_q279_plugin_reads.py::TestTheSubnets`
- `tests/test_q279_plugin_reads.py::TestTheSurface`
- `tests/test_q278_door.py::TestEveryReaderOfIpv6ReservationsAnswersForTheFile`
- `tests/test_q271.py::TestTheBundledPlugins`

### KEASTORE-035 - A revision taken from Kea's API is written over a file only with that file in front of the write
**Rule.** A restore on File over SSH of a revision of kind `kea` keeps the bytes the file has where the revision has none, refuses when the file cannot be read, and refuses when the file changed after it was read. A `raw` revision is a file's own content and is written exactly
**Established.** Q290 (the pass on 7.4.2: PW, a restore wrote Kea's "" over the bytes of the file; measured on Kea 3.0.5, 3.2.1 and 3.3.4).
**Enforced at.** `jen/services/unreported_keep.py`, `jen/routes/servers.py` (`config_history_restore`).
**Tests.**
- `tests/test_q290_p_restore.py::TestKeep`
- `tests/test_q290_p_restore.py::TestARestoreOnFileOverSSH`

### FORM-001 - A control that submits its form posts its own value: the dispatcher never disables the control it was handed, and each such control has a browser test that uses it
**Rule.** A `[data-submit]` control (a select, a file input, a checkbox or a form) submits its form through `base.html`'s dispatcher. A disabled control is not posted by a browser, so `jenBeginFullPageSubmit`
disables its submitter only when that is a BUTTON or an `input` of type submit, button or image; anything else is marked `aria-busy` and stays enabled. A route test posts the value itself and cannot see this:
every `data-submit` control in `templates/` and `plugins/*/templates` (eight since Q282) is listed, by template, in its place in the file and with its kind (`select[name=server]`, `input[name=csv_file]`, `form`), with the browser test that
changes it in Chromium and reads what reached the server or the Kea hosts' files. A new control without one fails the list, in any spelling of the attribute: any case, inside `{% if %}`, glued to a quote, on its own line; a control moved
within a file changes the keys. A select that writes to Kea never submits on change: every `<select data-submit>` is inside a form whose method is GET.
**Established.** Q281 (row DV of the pass on Q280: the Move selects moved a subnet to the top level, the CSV imports sent no file; in 7.3.2 too); Q282 (rows EC and EQ of the pass on Q281: one arrow key on a focused Move select was a change set on every server, so
the two Move selects have a Move button and the rule above holds; the count keys each control).
**Enforced at.** `templates/base.html` (`jenBeginFullPageSubmit`, the `[data-submit]` dispatcher); `tests/e2e/test_q281_data_submit.py` (`CONTROLS`), counted against the templates by `tests/test_q281_data_submit_src.py`.
**Tests.**
- `tests/test_q281_data_submit_src.py::test_every_data_submit_control_has_a_browser_test`
- `tests/test_q281_data_submit_src.py::test_a_select_that_submits_on_change_is_inside_a_form_that_reads`
- `tests/test_q281_data_submit_src.py::TestTheWalkSeesEverySpelling`
- `tests/test_q281_data_submit_src.py::test_the_dispatcher_never_disables_the_control_it_was_handed`
- `tests/e2e/test_q281_data_submit.py::test_the_ipv6_move_select_puts_the_subnet_in_the_network_chosen`
- `tests/e2e/test_q281_data_submit.py::test_the_ipv4_import_sends_its_file`
- `tests/e2e/test_q281_data_submit.py::test_the_arrow_keys_on_a_move_select_move_nothing_until_move_is_pressed`

### FORM-002 - The IPv6 subnet's Edit page writes only what the operator changed
**Rule.** The page is drawn from ONE server's answer and its save goes to every server. A field whose posted value equals the value the page opened with (the hidden `opened` list, `_opened_values6`) is
"leave as is" and is written to no server; an inherited lifetime is a placeholder, never a value; a save that changes nothing sends nothing and restarts nothing (a DNS list is compared after both sides are read the same way, `_dns_list`: the file's `a, b` or `a,` is the list the page writes as `a,b`). A pool list that IS changed is written to
every server as the page shows it, and the page says so beside the rows (Jen's servers hold the same subnets and pools: `docs/admin-guide.md`, "Servers that hold the same subnets and pools"). The `opened`
list is not trusted for anything but this comparison. A post with no readable `opened` (a script, a page opened before an upgrade, a forged value) takes the earlier meaning: every non-empty posted field and every posted pool row is a
change and is written to every server, which Kea's own test and the preview then judge; only an administrator who may edit the subnet can send it, and that administrator could type the same values. The protection is for the page as Jen draws it.
**Established.** Q281 (row DN of the pass on Q280: a lifetime save wrote one server's delegated-prefix pools and address pool onto every server); Q282 (rows EF and EQ of the pass on Q281: a DNS list the file holds with a space or a trailing comma was always a change; the
lifetimes and the list are pinned on two servers that hold different values).
**Enforced at.** `jen/routes/subnets.py` (`_opened_values6`, `_opened_json6`, `_patch_subnet6_fields`, `_compute_subnet6_edit_diff`).
**Tests.**
- `tests/test_q281_f2.py::TestTheEditPageWritesOnlyWhatWasChanged`
- `tests/test_q282_edit6.py::TestAnUntouchedFieldIsNotWritten`
- `tests/test_q282_edit6.py::TestATypedInheritedValueIsWritten`
- `tests/test_q282_edit6.py::TestAForgedOpenedWritesNothing`
- `tests/e2e/test_q281_edit6.py::TestTheIpv6EditPage`

## Retired ids

An id that is retired stays here, with the reason, so it is never given to a different rule. (None yet.)
