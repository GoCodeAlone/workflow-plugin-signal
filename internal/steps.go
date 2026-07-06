package internal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"

	"github.com/GoCodeAlone/libsignal-go/accountkeys"
	"github.com/GoCodeAlone/libsignal-go/address"
	"github.com/GoCodeAlone/libsignal-go/curve"
	"github.com/GoCodeAlone/libsignal-go/fingerprint"
	"github.com/GoCodeAlone/libsignal-go/kem"
	"github.com/GoCodeAlone/libsignal-go/protocol"
	"github.com/GoCodeAlone/libsignal-go/session"
	"github.com/GoCodeAlone/libsignal-go/usernames"
	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

// ExecuteSignalFingerprint computes a Signal safety number and scannable
// fingerprint from serialized identity public keys.
func ExecuteSignalFingerprint(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalFingerprintConfig, *contracts.SignalFingerprintInput],
) (*sdk.TypedStepResult[*contracts.SignalFingerprintOutput], error) {
	_ = ctx
	if req.Input == nil {
		return nil, fmt.Errorf("signal fingerprint: missing input")
	}
	version := firstNonZero(req.Input.GetVersion(), req.Config.GetVersion())
	iterations := firstNonZero(req.Input.GetIterations(), req.Config.GetIterations())
	display, scannableHex, err := computeSignalFingerprint("signal fingerprint", version, iterations, req.Input.GetLocalId(), req.Input.GetLocalKey(), req.Input.GetRemoteId(), req.Input.GetRemoteKey())
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.SignalFingerprintOutput]{
		Output: &contracts.SignalFingerprintOutput{
			Display:      display,
			ScannableHex: scannableHex,
		},
	}, nil
}

// ExecuteSignalFingerprintAssert computes a Signal fingerprint and fails closed
// unless the caller-provided expected safety-number evidence matches.
func ExecuteSignalFingerprintAssert(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalFingerprintAssertConfig, *contracts.SignalFingerprintAssertInput],
) (*sdk.TypedStepResult[*contracts.SignalFingerprintAssertOutput], error) {
	_ = ctx
	if req.Input == nil {
		return nil, fmt.Errorf("signal fingerprint assert: missing input")
	}
	version := firstNonZero(req.Input.GetVersion(), req.Config.GetVersion())
	iterations := firstNonZero(req.Input.GetIterations(), req.Config.GetIterations())
	display, scannableHex, err := computeSignalFingerprint("signal fingerprint assert", version, iterations, req.Input.GetLocalId(), req.Input.GetLocalKey(), req.Input.GetRemoteId(), req.Input.GetRemoteKey())
	if err != nil {
		return nil, err
	}

	expectedDisplay := firstNonEmpty(req.Input.GetExpectedDisplay(), req.Config.GetExpectedDisplay())
	expectedScannableHex := firstNonEmpty(req.Input.GetExpectedScannableHex(), req.Config.GetExpectedScannableHex())
	normalizedExpectedDisplay := normalizeSafetyNumber(expectedDisplay)
	normalizedExpectedScannable := normalizeScannableHex(expectedScannableHex)
	if normalizedExpectedDisplay == "" && normalizedExpectedScannable == "" {
		return nil, fmt.Errorf("signal fingerprint assert: expected_display or expected_scannable_hex is required")
	}

	matchedDisplay := false
	if normalizedExpectedDisplay != "" {
		matchedDisplay = normalizedExpectedDisplay == normalizeSafetyNumber(display)
		if !matchedDisplay {
			return nil, fmt.Errorf("signal fingerprint assert: mismatch")
		}
	}
	matchedScannable := false
	if normalizedExpectedScannable != "" {
		matchedScannable = normalizedExpectedScannable == normalizeScannableHex(scannableHex)
		if !matchedScannable {
			return nil, fmt.Errorf("signal fingerprint assert: mismatch")
		}
	}

	return &sdk.TypedStepResult[*contracts.SignalFingerprintAssertOutput]{
		Output: &contracts.SignalFingerprintAssertOutput{
			Verified:         true,
			Display:          display,
			ScannableHex:     scannableHex,
			MatchedDisplay:   matchedDisplay,
			MatchedScannable: matchedScannable,
		},
	}, nil
}

// ExecuteSignalTrustObserve computes a Signal fingerprint and evaluates it
// against a persistent trust policy store.
func ExecuteSignalTrustObserve(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput],
) (*sdk.TypedStepResult[*contracts.SignalTrustObserveOutput], error) {
	_ = ctx
	if req.Input == nil {
		return nil, fmt.Errorf("signal trust observe: missing input")
	}
	store, err := lookupSignalTrustStore(firstNonEmpty(req.Config.GetStoreRef(), req.Input.GetTrustRef()))
	if err != nil {
		return nil, fmt.Errorf("signal trust observe: %w", err)
	}
	policy := firstNonEmpty(req.Input.GetPolicy(), req.Config.GetPolicy(), signalTrustPolicyTOFU)
	version := firstNonZero(req.Input.GetVersion(), req.Config.GetVersion())
	iterations := firstNonZero(req.Input.GetIterations(), req.Config.GetIterations())
	display, scannableHex, err := computeSignalFingerprint("signal trust observe", version, iterations, req.Input.GetLocalId(), req.Input.GetLocalKey(), req.Input.GetRemoteId(), req.Input.GetRemoteKey())
	if err != nil {
		return nil, err
	}

	expectedDisplay := firstNonEmpty(req.Input.GetExpectedDisplay(), req.Config.GetExpectedDisplay())
	expectedScannableHex := firstNonEmpty(req.Input.GetExpectedScannableHex(), req.Config.GetExpectedScannableHex())
	matchedDisplay, matchedScannable, err := matchSignalTrustExpected(policy, display, scannableHex, expectedDisplay, expectedScannableHex)
	if err != nil {
		_ = store.auditDecision(req.Input.GetTrustRef(), "", signalTrustStatusExpectedMismatch, policy, req.Input.GetReasonRef())
		return nil, err
	}

	result, err := store.observe(signalTrustObserveRequest{
		trustRef:     req.Input.GetTrustRef(),
		localID:      req.Input.GetLocalId(),
		remoteID:     req.Input.GetRemoteId(),
		display:      display,
		scannableHex: scannableHex,
		policy:       policy,
		reasonRef:    req.Input.GetReasonRef(),
	})
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.SignalTrustObserveOutput]{
		Output: &contracts.SignalTrustObserveOutput{
			Trusted:          result.trusted,
			Status:           result.status,
			TrustRef:         result.record.TrustRef,
			RecordRef:        result.record.RecordRef,
			Display:          display,
			ScannableHex:     scannableHex,
			MatchedDisplay:   matchedDisplay,
			MatchedScannable: matchedScannable,
			Created:          result.created,
			Changed:          false,
		},
	}, nil
}

// ExecuteSignalTrustReset computes a Signal fingerprint and replaces an
// existing trusted record after caller-supplied approval metadata passes.
func ExecuteSignalTrustReset(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput],
) (*sdk.TypedStepResult[*contracts.SignalTrustResetOutput], error) {
	_ = ctx
	if req.Input == nil {
		return nil, fmt.Errorf("signal trust reset: missing input")
	}
	if req.Input.GetReasonRef() == "" {
		return nil, fmt.Errorf("signal trust reset: reason_ref is required")
	}
	store, err := lookupSignalTrustStore(firstNonEmpty(req.Config.GetStoreRef(), req.Input.GetTrustRef()))
	if err != nil {
		return nil, fmt.Errorf("signal trust reset: %w", err)
	}
	policy := firstNonEmpty(req.Input.GetPolicy(), req.Config.GetPolicy(), signalTrustPolicyRequireExisting)
	version := firstNonZero(req.Input.GetVersion(), req.Config.GetVersion())
	iterations := firstNonZero(req.Input.GetIterations(), req.Config.GetIterations())
	display, scannableHex, err := computeSignalFingerprint("signal trust reset", version, iterations, req.Input.GetLocalId(), req.Input.GetLocalKey(), req.Input.GetRemoteId(), req.Input.GetRemoteKey())
	if err != nil {
		return nil, err
	}

	result, err := store.reset(signalTrustResetRequest{
		trustRef:          req.Input.GetTrustRef(),
		localID:           req.Input.GetLocalId(),
		remoteID:          req.Input.GetRemoteId(),
		display:           display,
		scannableHex:      scannableHex,
		policy:            policy,
		reasonRef:         req.Input.GetReasonRef(),
		previousRecordRef: req.Input.GetPreviousRecordRef(),
		allowBootstrap:    req.Config.GetAllowBootstrap() || req.Input.GetAllowBootstrap(),
	})
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.SignalTrustResetOutput]{
		Output: &contracts.SignalTrustResetOutput{
			Trusted:           result.trusted,
			Status:            result.status,
			TrustRef:          result.record.TrustRef,
			RecordRef:         result.record.RecordRef,
			PreviousRecordRef: result.previousRecordRef,
			Rotated:           result.rotated,
			ReasonRef:         result.record.ReasonRef,
			FingerprintSha256: result.record.FingerprintSHA256,
		},
	}, nil
}

// ExecuteSignalTrustHistory returns bounded, redacted trust decision history.
func ExecuteSignalTrustHistory(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput],
) (*sdk.TypedStepResult[*contracts.SignalTrustHistoryOutput], error) {
	_ = ctx
	if req.Input == nil {
		req.Input = &contracts.SignalTrustHistoryInput{}
	}
	storeRef := firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef())
	store, err := lookupSignalTrustStore(storeRef)
	if err != nil {
		return nil, fmt.Errorf("signal trust history: %w", err)
	}
	statuses := req.Input.GetStatuses()
	if len(statuses) == 0 {
		statuses = req.Config.GetStatuses()
	}
	result, err := store.history(signalTrustHistoryRequest{
		trustRef:      req.Input.GetTrustRef(),
		limit:         firstNonZero(req.Input.GetLimit(), req.Config.GetLimit()),
		statuses:      statuses,
		sinceEventRef: req.Input.GetSinceEventRef(),
	})
	if err != nil {
		return nil, err
	}
	events := make([]*contracts.SignalTrustHistoryEvent, 0, len(result.events))
	for _, event := range result.events {
		events = append(events, &contracts.SignalTrustHistoryEvent{
			EventRef:          event.EventRef,
			StoreRef:          event.StoreRef,
			TrustRef:          event.TrustRef,
			Status:            event.Status,
			RecordRef:         event.RecordRef,
			PreviousRecordRef: event.PreviousRecordRef,
			ReasonRef:         event.ReasonRef,
			Policy:            event.Policy,
			AtUnix:            event.AtUnix,
		})
	}
	return &sdk.TypedStepResult[*contracts.SignalTrustHistoryOutput]{
		Output: &contracts.SignalTrustHistoryOutput{
			Events:       events,
			Count:        result.count,
			NextEventRef: result.nextEventRef,
			HistoryRef:   result.historyRef,
		},
	}, nil
}

// ExecuteSignalTrustPolicyCheck evaluates stored trust state before an app
// proceeds to send, seal, fan out, queue, or transport encrypted data.
func ExecuteSignalTrustPolicyCheck(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckConfig, *contracts.SignalTrustPolicyCheckInput],
) (*sdk.TypedStepResult[*contracts.SignalTrustPolicyCheckOutput], error) {
	_ = ctx
	if req.Input == nil {
		return nil, fmt.Errorf("signal trust policy check: missing input")
	}
	storeRef := firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef())
	store, err := lookupSignalTrustStore(storeRef)
	if err != nil {
		return nil, fmt.Errorf("signal trust policy check: %w", err)
	}
	allowedStatuses := req.Input.GetAllowedLastStatuses()
	if len(allowedStatuses) == 0 {
		allowedStatuses = req.Config.GetAllowedLastStatuses()
	}
	maxAge := firstNonZero(req.Input.GetMaxLastObservedAgeSeconds(), req.Config.GetMaxLastObservedAgeSeconds())
	allowedStatuses, maxAge, policyProfile, err := resolveSignalTrustPolicyProfile(
		firstNonEmpty(req.Input.GetPolicyProfile(), req.Config.GetPolicyProfile()),
		allowedStatuses,
		maxAge,
	)
	if err != nil {
		return nil, err
	}
	result, err := store.policyCheck(signalTrustPolicyCheckRequest{
		trustRef:                  req.Input.GetTrustRef(),
		requiredRecordRef:         req.Input.GetRequiredRecordRef(),
		allowedLastStatuses:       allowedStatuses,
		maxLastObservedAgeSeconds: maxAge,
		allowLegacyRecord:         req.Input.GetAllowLegacyRecord() || req.Config.GetAllowLegacyRecord(),
		policyProfile:             policyProfile,
	})
	if err != nil {
		return nil, err
	}
	output := &contracts.SignalTrustPolicyCheckOutput{
		Allowed:            result.allowed,
		Reason:             result.reason,
		TrustRef:           req.Input.GetTrustRef(),
		LastObservedAtUnix: result.lastObservedAtUnix,
		PolicyRef:          result.policyRef,
		PolicyProfile:      result.policyProfile,
	}
	if result.record != nil {
		output.TrustRef = result.record.TrustRef
		output.RecordRef = result.record.RecordRef
	}
	if result.lastEvent != nil {
		output.LastEventRef = result.lastEvent.EventRef
		output.LastStatus = result.lastEvent.Status
	}
	reportOnly := req.Input.GetReportOnly() || req.Config.GetReportOnly()
	if !result.allowed && !reportOnly {
		return nil, fmt.Errorf("signal trust policy check: %s", result.reason)
	}
	return &sdk.TypedStepResult[*contracts.SignalTrustPolicyCheckOutput]{Output: output}, nil
}

// ExecuteSignalTrustPolicyCheckBatch evaluates multiple stored trust refs as one
// application gate before fanout, room send, queue, or transport work.
func ExecuteSignalTrustPolicyCheckBatch(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput],
) (*sdk.TypedStepResult[*contracts.SignalTrustPolicyCheckBatchOutput], error) {
	_ = ctx
	if req.Input == nil {
		return nil, fmt.Errorf("signal trust policy check batch: missing input")
	}
	if len(req.Input.GetSubjects()) == 0 {
		return nil, fmt.Errorf("signal trust policy check batch: at least one check is required")
	}
	storeRef := firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef())
	store, err := lookupSignalTrustStore(storeRef)
	if err != nil {
		return nil, fmt.Errorf("signal trust policy check batch: %w", err)
	}

	reportOnly := req.Input.GetReportOnly() || req.Config.GetReportOnly()
	defaultAllowedStatuses := req.Input.GetAllowedLastStatuses()
	if len(defaultAllowedStatuses) == 0 {
		defaultAllowedStatuses = req.Config.GetAllowedLastStatuses()
	}
	defaultMaxAge := firstNonZero(req.Input.GetMaxLastObservedAgeSeconds(), req.Config.GetMaxLastObservedAgeSeconds())
	defaultAllowLegacy := req.Input.GetAllowLegacyRecord() || req.Config.GetAllowLegacyRecord()
	defaultProfile := firstNonEmpty(req.Input.GetPolicyProfile(), req.Config.GetPolicyProfile())
	_, _, outputPolicyProfile, err := resolveSignalTrustPolicyProfile(defaultProfile, defaultAllowedStatuses, defaultMaxAge)
	if err != nil {
		return nil, err
	}

	checks := make([]signalTrustPolicyCheckRequest, 0, len(req.Input.GetSubjects()))
	for i, subject := range req.Input.GetSubjects() {
		if subject == nil {
			return nil, fmt.Errorf("signal trust policy check batch: subject %d is nil", i)
		}
		allowedStatuses := subject.GetAllowedLastStatuses()
		if len(allowedStatuses) == 0 {
			allowedStatuses = defaultAllowedStatuses
		}
		maxAge := firstNonZero(subject.GetMaxLastObservedAgeSeconds(), defaultMaxAge)
		allowedStatuses, maxAge, policyProfile, err := resolveSignalTrustPolicyProfile(firstNonEmpty(subject.GetPolicyProfile(), defaultProfile), allowedStatuses, maxAge)
		if err != nil {
			return nil, err
		}
		checks = append(checks, signalTrustPolicyCheckRequest{
			trustRef:                  subject.GetTrustRef(),
			requiredRecordRef:         subject.GetRequiredRecordRef(),
			allowedLastStatuses:       allowedStatuses,
			maxLastObservedAgeSeconds: maxAge,
			allowLegacyRecord:         subject.GetAllowLegacyRecord() || defaultAllowLegacy,
			policyProfile:             policyProfile,
		})
	}
	results, err := store.policyCheckBatch(checks)
	if err != nil {
		return nil, err
	}

	output := &contracts.SignalTrustPolicyCheckBatchOutput{
		AllAllowed:    true,
		Decisions:     make([]*contracts.SignalTrustPolicyDecision, 0, len(results)),
		PolicyProfile: outputPolicyProfile,
	}
	var firstDenial *contracts.SignalTrustPolicyDecision
	for _, result := range results {
		decision := signalTrustPolicyDecisionOutput(result)
		output.Decisions = append(output.Decisions, decision)
		if decision.GetAllowed() {
			output.AllowedCount++
		} else {
			output.AllAllowed = false
			output.DeniedCount++
			if firstDenial == nil {
				firstDenial = decision
			}
		}
	}
	output.BatchPolicyRef = signalTrustPolicyBatchRef(storeRef, output.Decisions)
	if firstDenial != nil && !reportOnly {
		return nil, fmt.Errorf("signal trust policy check batch: %s: %s", firstDenial.GetTrustRef(), firstDenial.GetReason())
	}
	return &sdk.TypedStepResult[*contracts.SignalTrustPolicyCheckBatchOutput]{Output: output}, nil
}

func signalTrustPolicyDecisionOutput(result *signalTrustPolicyCheckResult) *contracts.SignalTrustPolicyDecision {
	output := &contracts.SignalTrustPolicyDecision{
		Allowed:            result.allowed,
		Reason:             result.reason,
		TrustRef:           result.trustRef,
		LastObservedAtUnix: result.lastObservedAtUnix,
		PolicyRef:          result.policyRef,
		PolicyProfile:      result.policyProfile,
	}
	if result.record != nil {
		output.TrustRef = result.record.TrustRef
		output.RecordRef = result.record.RecordRef
	}
	if result.lastEvent != nil {
		output.LastEventRef = result.lastEvent.EventRef
		output.LastStatus = result.lastEvent.Status
	}
	return output
}

func resolveSignalTrustPolicyProfile(profile string, explicitAllowedStatuses []string, explicitMaxAge uint32) ([]string, uint32, string, error) {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if profile == "" || profile == signalTrustPolicyProfileDefault {
		profile = signalTrustPolicyProfileAllowNew
	}

	var profileStatuses []string
	maxAge := uint32(0)
	switch profile {
	case signalTrustPolicyProfileAllowNew:
		profileStatuses = defaultSignalTrustPolicyAllowedStatuses
	case signalTrustPolicyProfileEstablishedOnly:
		profileStatuses = []string{signalTrustStatusTrusted, signalTrustStatusReset}
	case signalTrustPolicyProfileFresh30D:
		profileStatuses = defaultSignalTrustPolicyAllowedStatuses
		maxAge = signalTrustPolicyFresh30DMaxAgeSeconds
	case signalTrustPolicyProfileResetOnly:
		profileStatuses = []string{signalTrustStatusReset}
	default:
		return nil, 0, "", fmt.Errorf("signal trust policy check: unsupported trust policy profile %q", safeSignalTrustRefForError(profile))
	}

	if len(explicitAllowedStatuses) > 0 {
		profileStatuses = explicitAllowedStatuses
	}
	if explicitMaxAge > 0 {
		maxAge = explicitMaxAge
	}
	return append([]string(nil), profileStatuses...), maxAge, profile, nil
}

func matchSignalTrustExpected(policy, display, scannableHex, expectedDisplay, expectedScannableHex string) (bool, bool, error) {
	if policy != signalTrustPolicyPinExpected {
		return false, false, nil
	}
	normalizedExpectedDisplay := normalizeSafetyNumber(expectedDisplay)
	normalizedExpectedScannable := normalizeScannableHex(expectedScannableHex)
	if normalizedExpectedDisplay == "" && normalizedExpectedScannable == "" {
		return false, false, fmt.Errorf("signal trust observe: expected_mismatch: expected_display or expected_scannable_hex is required")
	}
	matchedDisplay := false
	if normalizedExpectedDisplay != "" {
		matchedDisplay = normalizedExpectedDisplay == normalizeSafetyNumber(display)
		if !matchedDisplay {
			return false, false, fmt.Errorf("signal trust observe: expected_mismatch")
		}
	}
	matchedScannable := false
	if normalizedExpectedScannable != "" {
		matchedScannable = normalizedExpectedScannable == normalizeScannableHex(scannableHex)
		if !matchedScannable {
			return matchedDisplay, false, fmt.Errorf("signal trust observe: expected_mismatch")
		}
	}
	return matchedDisplay, matchedScannable, nil
}

func computeSignalFingerprint(operation string, version, iterations uint32, localID, localKeyValue, remoteID, remoteKeyValue string) (string, string, error) {
	localKey, err := decodePublicKey(localKeyValue)
	if err != nil {
		return "", "", fmt.Errorf("%s: localKey: %w", operation, err)
	}
	remoteKey, err := decodePublicKey(remoteKeyValue)
	if err != nil {
		return "", "", fmt.Errorf("%s: remoteKey: %w", operation, err)
	}
	fp, err := fingerprint.New(version, iterations, []byte(localID), localKey, []byte(remoteID), remoteKey)
	if err != nil {
		return "", "", fmt.Errorf("%s: compute: %w", operation, err)
	}
	scannable, err := fp.Scannable.Serialize()
	if err != nil {
		return "", "", fmt.Errorf("%s: serialize scannable: %w", operation, err)
	}
	return fp.DisplayString(), hex.EncodeToString(scannable), nil
}

func normalizeSafetyNumber(value string) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeScannableHex(value string) string {
	var b strings.Builder
	for _, r := range value {
		if !unicode.IsSpace(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

func ExecuteSignalSessionPrepare(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.SessionPrepareConfig, *contracts.SessionPrepareInput],
) (*sdk.TypedStepResult[*contracts.SessionPrepareOutput], error) {
	identity, err := lookupSignalIdentity(firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()))
	if err != nil {
		return nil, fmt.Errorf("signal session prepare: %w", err)
	}
	signedSig, err := identity.identity.PrivateKey.CalculateSignature(rand.Reader, identity.signedPre.PublicKey.Serialize())
	if err != nil {
		return nil, fmt.Errorf("signal session prepare: signed pre-key signature: %w", err)
	}
	kyberSig, err := identity.identity.PrivateKey.CalculateSignature(rand.Reader, identity.kyber.PublicKey.Serialize())
	if err != nil {
		return nil, fmt.Errorf("signal session prepare: kyber pre-key signature: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.SessionPrepareOutput]{
		Output: &contracts.SessionPrepareOutput{
			Bundle: &contracts.PreKeyBundle{
				IdentityRef:           identity.ref,
				LocalId:               identity.localID,
				DeviceId:              identity.deviceID,
				RegistrationId:        identity.registrationID,
				PreKeyId:              identity.preKeyID,
				PreKey:                hex.EncodeToString(identity.oneTime.PublicKey.Serialize()),
				SignedPreKeyId:        identity.signedPreKeyID,
				SignedPreKey:          hex.EncodeToString(identity.signedPre.PublicKey.Serialize()),
				SignedPreKeySignature: hex.EncodeToString(signedSig),
				KyberPreKeyId:         identity.kyberPreKeyID,
				KyberPreKey:           hex.EncodeToString(identity.kyber.PublicKey.Serialize()),
				KyberPreKeySignature:  hex.EncodeToString(kyberSig),
				IdentityKey:           hex.EncodeToString(identity.identity.PublicKey.Serialize()),
			},
		},
	}, nil
}

func ExecuteSignalEncrypt(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalEncryptConfig, *contracts.SignalEncryptInput],
) (*sdk.TypedStepResult[*contracts.SignalEncryptOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal encrypt: missing input")
	}
	local, err := lookupSignalIdentity(firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()))
	if err != nil {
		return nil, fmt.Errorf("signal encrypt: %w", err)
	}
	bundle := req.Input.GetRemoteBundle()
	if bundle == nil {
		return nil, fmt.Errorf("signal encrypt: remote_bundle is required")
	}
	remoteID := firstNonEmpty(req.Input.GetRemoteId(), bundle.GetLocalId())
	remoteDeviceID := firstNonZero(req.Input.GetRemoteDeviceId(), bundle.GetDeviceId())
	remoteAddr, err := protocolAddress(remoteID, remoteDeviceID)
	if err != nil {
		return nil, fmt.Errorf("signal encrypt: remote address: %w", err)
	}
	sessionBundle, err := preKeyBundleFromContract(bundle)
	if err != nil {
		return nil, fmt.Errorf("signal encrypt: remote bundle: %w", err)
	}
	if err := session.ProcessPreKeyBundle(ctx, rand.Reader, remoteAddr, sessionBundle, local.sessionStore, local.identityStore); err != nil {
		return nil, fmt.Errorf("signal encrypt: process pre-key bundle: %w", err)
	}
	signalMsg, preKeyMsg, err := session.Encrypt(ctx, req.Input.GetPlaintext(), remoteAddr, local.sessionStore, local.identityStore, nil, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signal encrypt: encrypt: %w", err)
	}
	messageType := "signal"
	var ciphertext []byte
	if preKeyMsg != nil {
		messageType = "prekey"
		ciphertext = preKeyMsg.Serialize()
	} else {
		ciphertext = signalMsg.Serialize()
	}
	return &sdk.TypedStepResult[*contracts.SignalEncryptOutput]{
		Output: &contracts.SignalEncryptOutput{
			Envelope: &contracts.SignalEnvelope{
				SenderId:          local.localID,
				SenderDeviceId:    local.deviceID,
				RecipientId:       remoteID,
				RecipientDeviceId: remoteDeviceID,
				MessageType:       messageType,
				Ciphertext:        ciphertext,
			},
		},
	}, nil
}

func ExecuteSignalDecrypt(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.SignalDecryptConfig, *contracts.SignalDecryptInput],
) (*sdk.TypedStepResult[*contracts.SignalDecryptOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal decrypt: missing input")
	}
	requiredPrincipal := req.Config.GetRequiredPrincipal()
	if requiredPrincipal != "" && req.Input.GetPrincipal() != requiredPrincipal {
		return decryptDenied("principal is not authorized"), nil
	}
	local, err := lookupSignalIdentity(firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()))
	if err != nil {
		return nil, fmt.Errorf("signal decrypt: %w", err)
	}
	envelope := req.Input.GetEnvelope()
	if envelope == nil {
		return nil, fmt.Errorf("signal decrypt: envelope is required")
	}
	senderAddr, err := protocolAddress(envelope.GetSenderId(), envelope.GetSenderDeviceId())
	if err != nil {
		return nil, fmt.Errorf("signal decrypt: sender address: %w", err)
	}

	var signalMsg *protocol.SignalMessage
	switch envelope.GetMessageType() {
	case "prekey":
		preKeyMsg, err := protocol.DeserializePreKeySignalMessage(envelope.GetCiphertext())
		if err != nil {
			return nil, fmt.Errorf("signal decrypt: parse pre-key message: %w", err)
		}
		state, err := session.InitializeBobSession(session.BobParams{
			OurIdentity:   local.identity,
			OurSignedPre:  local.signedPre,
			OurOneTime:    &local.oneTime,
			OurKyber:      local.kyber,
			TheirIdentity: preKeyMsg.IdentityKey(),
			TheirBaseKey:  preKeyMsg.BaseKey(),
			KyberCipher:   preKeyMsg.KyberCiphertext(),
		})
		if err != nil {
			return nil, fmt.Errorf("signal decrypt: initialize session: %w", err)
		}
		if err := local.sessionStore.StoreSession(ctx, senderAddr, session.NewSessionRecord(state)); err != nil {
			return nil, fmt.Errorf("signal decrypt: store session: %w", err)
		}
		signalMsg = preKeyMsg.Message()
	case "signal":
		msg, err := protocol.DeserializeSignalMessage(envelope.GetCiphertext())
		if err != nil {
			return nil, fmt.Errorf("signal decrypt: parse signal message: %w", err)
		}
		signalMsg = msg
	default:
		return nil, fmt.Errorf("signal decrypt: unsupported message_type %q", envelope.GetMessageType())
	}

	plaintext, err := session.Decrypt(ctx, signalMsg, senderAddr, local.sessionStore, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signal decrypt: decrypt: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.SignalDecryptOutput]{
		Output: &contracts.SignalDecryptOutput{Plaintext: plaintext},
	}, nil
}

// ExecuteSignalAccountKeys derives Signal account keys from an entropy pool.
func ExecuteSignalAccountKeys(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.AccountKeysConfig, *contracts.AccountKeysInput],
) (*sdk.TypedStepResult[*contracts.AccountKeysOutput], error) {
	poolText := firstNonEmpty(req.Input.GetEntropyPool(), req.Config.GetEntropyPool())
	var pool accountkeys.AccountEntropyPool
	var err error
	if poolText == "" {
		pool, err = accountkeys.GenerateAccountEntropyPool()
	} else {
		pool, err = accountkeys.ParseAccountEntropyPool(poolText)
	}
	if err != nil {
		return nil, fmt.Errorf("signal account keys: entropy_pool: %w", err)
	}

	backupKey := accountkeys.DeriveBackupKey(pool)
	svrKey := pool.DeriveSVRKey()
	output := &contracts.AccountKeysOutput{
		EntropyPool: pool.String(),
		SvrKey:      cloneBytes(svrKey[:]),
		BackupKey:   cloneBytes(backupKey[:]),
	}

	if aciRaw := firstBytes(req.Input.GetAci(), req.Config.GetAci()); len(aciRaw) > 0 {
		aci, err := serviceIDFromACI(aciRaw)
		if err != nil {
			return nil, fmt.Errorf("signal account keys: aci: %w", err)
		}
		backupID := backupKey.DeriveBackupID(aci)
		output.BackupId = cloneBytes(backupID[:])
	}

	pin := firstNonEmpty(req.Input.GetPin(), req.Config.GetPin())
	if pin != "" {
		salt, err := resolvePINSalt(req)
		if err != nil {
			return nil, fmt.Errorf("signal account keys: pin_salt: %w", err)
		}
		hash := accountkeys.CreatePinHash([]byte(pin), salt)
		output.PinSalt = cloneBytes(salt[:])
		output.PinAccessKey = cloneBytes(hash.AccessKey[:])
		output.PinEncryptionKey = cloneBytes(hash.EncryptionKey[:])
	}

	return &sdk.TypedStepResult[*contracts.AccountKeysOutput]{Output: output}, nil
}

// ExecuteSignalUsernameArtifactPrepare prepares username reserve/link artifacts.
func ExecuteSignalUsernameArtifactPrepare(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.UsernameArtifactPrepareConfig, *contracts.UsernameArtifactPrepareInput],
) (*sdk.TypedStepResult[*contracts.UsernameArtifactPrepareOutput], error) {
	username := firstNonEmpty(req.Input.GetUsername(), req.Config.GetUsername())
	candidateNickname := firstNonEmpty(req.Input.GetCandidateNickname(), req.Config.GetCandidateNickname())
	includeLink := req.Input.GetIncludeLink() || req.Config.GetIncludeLink()
	output := &contracts.UsernameArtifactPrepareOutput{
		ProofStatus:             "deferred",
		ProofRequiredForConfirm: true,
		Algorithm:               "signal-username-ristretto-v1",
		UpstreamTag:             "v0.96.4",
	}

	if username != "" {
		hash, err := usernames.Hash(username)
		if err != nil {
			return nil, fmt.Errorf("signal username artifact prepare: hash: %w", err)
		}
		output.Username = username
		output.UsernameHash = cloneBytes(hash[:])
		output.UsernameHashHex = hash.String()
	}

	if candidateNickname != "" {
		candidates, err := usernames.CandidatesWithHashes(candidateNickname, usernames.DefaultNicknameLimits())
		if err != nil {
			return nil, fmt.Errorf("signal username artifact prepare: candidates: %w", err)
		}
		count := firstNonZero(req.Input.GetCandidateCount(), req.Config.GetCandidateCount())
		if count > 0 && int(count) < len(candidates) {
			candidates = candidates[:count]
		}
		output.Candidates = make([]*contracts.UsernameCandidateArtifact, 0, len(candidates))
		for _, candidate := range candidates {
			output.Candidates = append(output.Candidates, &contracts.UsernameCandidateArtifact{
				Username:        candidate.Username,
				UsernameHash:    cloneBytes(candidate.Hash[:]),
				UsernameHashHex: candidate.HashHex,
			})
		}
	}

	if username == "" && len(output.Candidates) == 0 {
		return nil, fmt.Errorf("signal username artifact prepare: username or candidate_nickname is required")
	}

	if includeLink {
		if username == "" {
			return nil, fmt.Errorf("signal username artifact prepare: username is required when include_link is true")
		}
		var entropy *[usernames.LinkEntropySize]byte
		if entropyRaw := firstBytes(req.Input.GetLinkEntropy(), req.Config.GetLinkEntropy()); len(entropyRaw) > 0 {
			arr, err := usernameEntropy(entropyRaw)
			if err != nil {
				return nil, fmt.Errorf("signal username artifact prepare: link_entropy: %w", err)
			}
			entropy = &arr
		}
		link, err := usernames.CreateLink(username, entropy)
		if err != nil {
			return nil, fmt.Errorf("signal username artifact prepare: link: %w", err)
		}
		output.LinkEntropy = cloneBytes(link.Entropy[:])
		output.EncryptedUsername = cloneBytes(link.EncryptedUsername)
		output.LinkBuffer = link.Buffer()
	}

	return &sdk.TypedStepResult[*contracts.UsernameArtifactPrepareOutput]{Output: output}, nil
}

// ExecuteSignalUsernameLinkCreate creates a Signal username-link ciphertext.
func ExecuteSignalUsernameLinkCreate(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.UsernameLinkCreateConfig, *contracts.UsernameLinkCreateInput],
) (*sdk.TypedStepResult[*contracts.UsernameLinkCreateOutput], error) {
	username := firstNonEmpty(req.Input.GetUsername(), req.Config.GetUsername())
	if username == "" {
		return nil, fmt.Errorf("signal username link create: username is required")
	}
	var entropy *[usernames.LinkEntropySize]byte
	if entropyRaw := firstBytes(req.Input.GetEntropy(), req.Config.GetEntropy()); len(entropyRaw) > 0 {
		arr, err := usernameEntropy(entropyRaw)
		if err != nil {
			return nil, fmt.Errorf("signal username link create: entropy: %w", err)
		}
		entropy = &arr
	}
	link, err := usernames.CreateLink(username, entropy)
	if err != nil {
		return nil, fmt.Errorf("signal username link create: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.UsernameLinkCreateOutput]{
		Output: &contracts.UsernameLinkCreateOutput{
			Entropy:           cloneBytes(link.Entropy[:]),
			EncryptedUsername: cloneBytes(link.EncryptedUsername),
			LinkBuffer:        link.Buffer(),
		},
	}, nil
}

// ExecuteSignalUsernameLinkDecrypt decrypts a Signal username-link ciphertext.
func ExecuteSignalUsernameLinkDecrypt(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.UsernameLinkDecryptConfig, *contracts.UsernameLinkDecryptInput],
) (*sdk.TypedStepResult[*contracts.UsernameLinkDecryptOutput], error) {
	entropyRaw := firstBytes(req.Input.GetEntropy(), req.Config.GetEntropy())
	encrypted := cloneBytes(req.Input.GetEncryptedUsername())
	if len(req.Input.GetLinkBuffer()) > 0 {
		link, err := usernames.ParseLinkBuffer(req.Input.GetLinkBuffer())
		if err != nil {
			return nil, fmt.Errorf("signal username link decrypt: link_buffer: %w", err)
		}
		if len(entropyRaw) == 0 {
			entropyRaw = link.Entropy[:]
		}
		if len(encrypted) == 0 {
			encrypted = link.EncryptedUsername
		}
	}
	entropy, err := usernameEntropy(entropyRaw)
	if err != nil {
		return nil, fmt.Errorf("signal username link decrypt: entropy: %w", err)
	}
	if len(encrypted) == 0 {
		return nil, fmt.Errorf("signal username link decrypt: encrypted_username is required")
	}
	username, err := usernames.DecryptUsername(entropy, encrypted)
	if err != nil {
		return nil, fmt.Errorf("signal username link decrypt: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.UsernameLinkDecryptOutput]{
		Output: &contracts.UsernameLinkDecryptOutput{Username: username},
	}, nil
}

func decodePublicKey(value string) (curve.PublicKey, error) {
	raw, err := hex.DecodeString(value)
	if err != nil {
		return curve.PublicKey{}, err
	}
	return curve.DeserializePublicKey(raw)
}

func firstNonZero(values ...uint32) uint32 {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func firstBytes(values ...[]byte) []byte {
	for _, value := range values {
		if len(value) != 0 {
			return value
		}
	}
	return nil
}

func protocolAddress(name string, deviceID uint32) (address.ProtocolAddress, error) {
	device, err := address.NewDeviceID(deviceID)
	if err != nil {
		return address.ProtocolAddress{}, err
	}
	return address.NewProtocolAddress(name, device), nil
}

func preKeyBundleFromContract(bundle *contracts.PreKeyBundle) (*session.PreKeyBundle, error) {
	preKey, err := decodePublicKey(bundle.GetPreKey())
	if err != nil {
		return nil, fmt.Errorf("pre_key: %w", err)
	}
	signedPreKey, err := decodePublicKey(bundle.GetSignedPreKey())
	if err != nil {
		return nil, fmt.Errorf("signed_pre_key: %w", err)
	}
	kyberPreKey, err := decodeKEMPublicKey(bundle.GetKyberPreKey())
	if err != nil {
		return nil, fmt.Errorf("kyber_pre_key: %w", err)
	}
	identityKey, err := decodePublicKey(bundle.GetIdentityKey())
	if err != nil {
		return nil, fmt.Errorf("identity_key: %w", err)
	}
	signedSig, err := hex.DecodeString(bundle.GetSignedPreKeySignature())
	if err != nil {
		return nil, fmt.Errorf("signed_pre_key_signature: %w", err)
	}
	kyberSig, err := hex.DecodeString(bundle.GetKyberPreKeySignature())
	if err != nil {
		return nil, fmt.Errorf("kyber_pre_key_signature: %w", err)
	}
	preKeyID := bundle.GetPreKeyId()
	return session.NewPreKeyBundle(session.PreKeyBundleParams{
		RegistrationID:  bundle.GetRegistrationId(),
		DeviceID:        bundle.GetDeviceId(),
		PreKeyID:        &preKeyID,
		PreKey:          &preKey,
		SignedPreKeyID:  bundle.GetSignedPreKeyId(),
		SignedPreKey:    signedPreKey,
		SignedPreKeySig: signedSig,
		KyberPreKeyID:   bundle.GetKyberPreKeyId(),
		KyberPreKey:     kyberPreKey,
		KyberPreKeySig:  kyberSig,
		IdentityKey:     identityKey,
	})
}

func decodeKEMPublicKey(value string) (kem.PublicKey, error) {
	raw, err := hex.DecodeString(value)
	if err != nil {
		return kem.PublicKey{}, err
	}
	return kem.DeserializePublicKey(raw)
}

func decryptDenied(message string) *sdk.TypedStepResult[*contracts.SignalDecryptOutput] {
	return &sdk.TypedStepResult[*contracts.SignalDecryptOutput]{
		Output: &contracts.SignalDecryptOutput{
			Denied: true,
			Error:  message,
		},
	}
}

func serviceIDFromACI(raw []byte) (address.ServiceID, error) {
	if len(raw) != address.UUIDLen {
		return address.ServiceID{}, fmt.Errorf("must be %d bytes, got %d", address.UUIDLen, len(raw))
	}
	var uuid [address.UUIDLen]byte
	copy(uuid[:], raw)
	return address.NewACI(uuid), nil
}

func resolvePINSalt(req sdk.TypedStepRequest[*contracts.AccountKeysConfig, *contracts.AccountKeysInput]) ([32]byte, error) {
	if saltRaw := firstBytes(req.Input.GetPinSalt(), req.Config.GetPinSalt()); len(saltRaw) > 0 {
		if len(saltRaw) != 32 {
			return [32]byte{}, fmt.Errorf("must be 32 bytes, got %d", len(saltRaw))
		}
		var salt [32]byte
		copy(salt[:], saltRaw)
		return salt, nil
	}
	username := firstNonEmpty(req.Input.GetPinSaltUsername(), req.Config.GetPinSaltUsername())
	groupID := firstNonZero64(req.Input.GetPinSaltGroupId(), req.Config.GetPinSaltGroupId())
	if username == "" || groupID == 0 {
		return [32]byte{}, fmt.Errorf("pin_salt or pin_salt_username plus pin_salt_group_id is required when pin is set")
	}
	return accountkeys.MakePINSalt(username, groupID), nil
}

func firstNonZero64(values ...uint64) uint64 {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func usernameEntropy(raw []byte) ([usernames.LinkEntropySize]byte, error) {
	if len(raw) != usernames.LinkEntropySize {
		return [usernames.LinkEntropySize]byte{}, fmt.Errorf("must be %d bytes, got %d", usernames.LinkEntropySize, len(raw))
	}
	var entropy [usernames.LinkEntropySize]byte
	copy(entropy[:], raw)
	return entropy, nil
}

func cloneBytes(in []byte) []byte {
	return append([]byte(nil), in...)
}
