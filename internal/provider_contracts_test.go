package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/GoCodeAlone/workflow/plugin/external/proto"
	"github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestSignalProviderDeclaresStrictPhaseOneContracts(t *testing.T) {
	provider := NewSignalProvider()
	moduleProvider, ok := any(provider).(sdk.TypedModuleProvider)
	if !ok {
		t.Fatal("expected typed module provider")
	}
	stepProvider, ok := any(provider).(sdk.TypedStepProvider)
	if !ok {
		t.Fatal("expected typed step provider")
	}
	contractProvider, ok := any(provider).(sdk.ContractProvider)
	if !ok {
		t.Fatal("expected contract provider")
	}

	assertStringSet(t, moduleProvider.TypedModuleTypes(), []string{
		"signal.identity_store",
		"signal.space",
		"signal.official_service_boundary",
		"signal.service_transport",
		"signal.live_policy",
		"signal.key_custody",
		"signal.persistent_custody",
		"signal.custody_store",
		"signal.envelope_store",
		"signal.account_ref",
		"signal.public_prekey_directory",
		"signal.trust_store",
		"signal.device_directory",
		"trigger.signal_envelope",
		"trigger.signal_service_envelope",
	})
	assertStringSet(t, stepProvider.TypedStepTypes(), []string{
		"step.signal_session_prepare",
		"step.signal_encrypt",
		"step.signal_decrypt",
		"step.signal_sender_certificate_issue",
		"step.signal_sender_seal",
		"step.signal_sender_seal_fanout",
		"step.signal_sender_unseal",
		"step.signal_fingerprint",
		"step.signal_fingerprint_assert",
		"step.signal_trust_observe",
		"step.signal_trust_reset",
		"step.signal_trust_history",
		"step.signal_trust_policy_check",
		"step.signal_trust_policy_check_batch",
		"step.signal_account_keys",
		"step.signal_username_artifact_prepare",
		"step.signal_username_link_create",
		"step.signal_username_link_decrypt",
		"step.signal_service_contract_check",
		"step.signal_service_compliance_check",
		"step.signal_service_policy_check",
		"step.signal_service_approval_validate",
		"step.signal_service_live_submit",
		"step.signal_service_register_prepare",
		"step.signal_service_link_prepare",
		"step.signal_service_send_prepare",
		"step.signal_service_receive_admit",
		"step.signal_service_challenge_respond",
		"step.signal_username_proof_prepare",
		"step.signal_backup_manifest_verify",
		"step.signal_backup_auth_prepare",
		"step.signal_service_test_register",
		"step.signal_service_test_link_device",
		"step.signal_service_test_send",
		"step.signal_service_test_receive",
		"step.signal_service_test_username_reserve",
		"step.signal_service_test_backup_upload",
		"step.signal_service_test_backup_download",
		"step.signal_custody_create",
		"step.signal_custody_rotate",
		"step.signal_custody_restore",
		"step.signal_custody_revoke",
		"step.signal_custody_inspect",
		"step.signal_custody_attest",
		"step.signal_custody_export_request",
		"step.signal_outbox_enqueue",
		"step.signal_outbox_claim",
		"step.signal_outbox_claim_next",
		"step.signal_outbox_claim_batch",
		"step.signal_outbox_handoff",
		"step.signal_outbox_handoff_batch",
		"step.signal_transport_admit",
		"step.signal_transport_admit_batch",
		"step.signal_outbox_ack",
		"step.signal_outbox_ack_batch",
		"step.signal_outbox_release",
		"step.signal_outbox_release_batch",
		"step.signal_envelope_status",
		"step.signal_outbox_dead_letter",
		"step.signal_outbox_requeue",
		"step.signal_envelope_purge",
		"step.signal_inbox_claim",
		"step.signal_inbox_claim_next",
		"step.signal_inbox_claim_batch",
		"step.signal_inbox_reclaim_stale",
		"step.signal_inbox_release",
		"step.signal_inbox_release_batch",
		"step.signal_inbox_ack",
		"step.signal_inbox_ack_batch",
		"step.signal_inbox_dead_letter",
		"step.signal_inbox_dead_letter_batch",
		"step.signal_inbox_requeue",
		"step.signal_outbox_enqueue_batch",
		"step.signal_transport_receipt_issue",
		"step.signal_transport_receipt_verify",
		"step.signal_transport_receipt_verify_batch",
		"step.signal_inbox_receive",
		"step.signal_inbox_decrypt",
		"step.signal_blob_encrypt",
		"step.signal_blob_decrypt",
		"step.signal_public_prekey_publish",
		"step.signal_public_prekey_resolve",
		"step.signal_device_publish",
		"step.signal_device_list",
		"step.signal_device_revoke",
		"step.signal_device_fanout_prepare",
	})

	registry := contractProvider.ContractRegistry()
	if registry == nil {
		t.Fatal("expected contract registry")
	}
	if registry.FileDescriptorSet == nil || len(registry.FileDescriptorSet.File) == 0 {
		t.Fatal("expected descriptor set")
	}
	files, err := protodesc.NewFiles(registry.FileDescriptorSet)
	if err != nil {
		t.Fatalf("descriptor set: %v", err)
	}

	contractsByKey := map[string]*pb.ContractDescriptor{}
	for _, descriptor := range registry.Contracts {
		if descriptor.Mode != pb.ContractMode_CONTRACT_MODE_STRICT_PROTO {
			t.Fatalf("%s mode = %s, want strict proto", contractKey(descriptor), descriptor.Mode)
		}
		switch descriptor.Kind {
		case pb.ContractKind_CONTRACT_KIND_MODULE:
			contractsByKey["module:"+descriptor.ModuleType] = descriptor
		case pb.ContractKind_CONTRACT_KIND_STEP:
			contractsByKey["step:"+descriptor.StepType] = descriptor
		default:
			t.Fatalf("unexpected contract kind %s", descriptor.Kind)
		}
		for _, name := range []string{descriptor.ConfigMessage, descriptor.InputMessage, descriptor.OutputMessage} {
			if name == "" {
				continue
			}
			if _, err := files.FindDescriptorByName(protoreflect.FullName(name)); err != nil {
				t.Fatalf("%s references unknown message %s: %v", contractKey(descriptor), name, err)
			}
			if name == "google.protobuf.StringValue" {
				t.Fatalf("%s still uses wrapper JSON contract", contractKey(descriptor))
			}
		}
	}

	for _, key := range []string{
		"module:signal.identity_store",
		"module:signal.space",
		"module:signal.official_service_boundary",
		"module:signal.service_transport",
		"module:signal.live_policy",
		"module:signal.key_custody",
		"module:signal.persistent_custody",
		"module:signal.custody_store",
		"module:signal.envelope_store",
		"module:signal.account_ref",
		"module:signal.public_prekey_directory",
		"module:signal.trust_store",
		"module:signal.device_directory",
		"module:trigger.signal_envelope",
		"module:trigger.signal_service_envelope",
		"step:step.signal_session_prepare",
		"step:step.signal_encrypt",
		"step:step.signal_decrypt",
		"step:step.signal_sender_certificate_issue",
		"step:step.signal_sender_seal",
		"step:step.signal_sender_seal_fanout",
		"step:step.signal_sender_unseal",
		"step:step.signal_fingerprint",
		"step:step.signal_fingerprint_assert",
		"step:step.signal_trust_observe",
		"step:step.signal_trust_reset",
		"step:step.signal_trust_history",
		"step:step.signal_trust_policy_check",
		"step:step.signal_trust_policy_check_batch",
		"step:step.signal_account_keys",
		"step:step.signal_username_artifact_prepare",
		"step:step.signal_username_link_create",
		"step:step.signal_username_link_decrypt",
		"step:step.signal_service_contract_check",
		"step:step.signal_service_compliance_check",
		"step:step.signal_service_policy_check",
		"step:step.signal_service_approval_validate",
		"step:step.signal_service_live_submit",
		"step:step.signal_service_register_prepare",
		"step:step.signal_service_link_prepare",
		"step:step.signal_service_send_prepare",
		"step:step.signal_service_receive_admit",
		"step:step.signal_service_challenge_respond",
		"step:step.signal_username_proof_prepare",
		"step:step.signal_backup_manifest_verify",
		"step:step.signal_backup_auth_prepare",
		"step:step.signal_service_test_register",
		"step:step.signal_service_test_link_device",
		"step:step.signal_service_test_send",
		"step:step.signal_service_test_receive",
		"step:step.signal_service_test_username_reserve",
		"step:step.signal_service_test_backup_upload",
		"step:step.signal_service_test_backup_download",
		"step:step.signal_custody_create",
		"step:step.signal_custody_rotate",
		"step:step.signal_custody_restore",
		"step:step.signal_custody_revoke",
		"step:step.signal_custody_inspect",
		"step:step.signal_custody_attest",
		"step:step.signal_custody_export_request",
		"step:step.signal_outbox_enqueue",
		"step:step.signal_outbox_claim",
		"step:step.signal_outbox_claim_next",
		"step:step.signal_outbox_claim_batch",
		"step:step.signal_outbox_handoff",
		"step:step.signal_outbox_handoff_batch",
		"step:step.signal_transport_admit",
		"step:step.signal_transport_admit_batch",
		"step:step.signal_outbox_ack",
		"step:step.signal_outbox_ack_batch",
		"step:step.signal_outbox_release",
		"step:step.signal_outbox_release_batch",
		"step:step.signal_envelope_status",
		"step:step.signal_outbox_dead_letter",
		"step:step.signal_outbox_requeue",
		"step:step.signal_envelope_purge",
		"step:step.signal_inbox_claim",
		"step:step.signal_inbox_claim_next",
		"step:step.signal_inbox_claim_batch",
		"step:step.signal_inbox_reclaim_stale",
		"step:step.signal_inbox_release",
		"step:step.signal_inbox_release_batch",
		"step:step.signal_inbox_ack",
		"step:step.signal_inbox_ack_batch",
		"step:step.signal_inbox_dead_letter",
		"step:step.signal_inbox_dead_letter_batch",
		"step:step.signal_inbox_requeue",
		"step:step.signal_outbox_enqueue_batch",
		"step:step.signal_transport_receipt_issue",
		"step:step.signal_transport_receipt_verify",
		"step:step.signal_transport_receipt_verify_batch",
		"step:step.signal_inbox_receive",
		"step:step.signal_inbox_decrypt",
		"step:step.signal_blob_encrypt",
		"step:step.signal_blob_decrypt",
		"step:step.signal_public_prekey_publish",
		"step:step.signal_public_prekey_resolve",
		"step:step.signal_device_publish",
		"step:step.signal_device_list",
		"step:step.signal_device_revoke",
		"step:step.signal_device_fanout_prepare",
	} {
		if _, ok := contractsByKey[key]; !ok {
			t.Fatalf("missing contract %s", key)
		}
	}
}

func TestPluginJSONCapabilitiesMatchRuntimeProvider(t *testing.T) {
	provider := NewSignalProvider()
	var manifest struct {
		Capabilities struct {
			ModuleTypes  []string `json:"moduleTypes"`
			StepTypes    []string `json:"stepTypes"`
			TriggerTypes []string `json:"triggerTypes"`
		} `json:"capabilities"`
	}
	raw, err := os.ReadFile(filepath.Join("..", "plugin.json"))
	if err != nil {
		t.Fatalf("read plugin.json: %v", err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode plugin.json: %v", err)
	}
	assertStringSet(t, manifest.Capabilities.ModuleTypes, []string{
		"signal.identity_store",
		"signal.space",
		"signal.official_service_boundary",
		"signal.service_transport",
		"signal.live_policy",
		"signal.key_custody",
		"signal.persistent_custody",
		"signal.custody_store",
		"signal.envelope_store",
		"signal.account_ref",
		"signal.public_prekey_directory",
		"signal.trust_store",
		"signal.device_directory",
	})
	assertStringSet(t, manifest.Capabilities.TriggerTypes, []string{
		"trigger.signal_envelope",
		"trigger.signal_service_envelope",
	})
	assertStringSet(t, manifest.Capabilities.StepTypes, provider.TypedStepTypes())
}

func TestProviderContractsDeclareCustodyV2(t *testing.T) {
	provider := NewSignalProvider()
	moduleProvider, ok := any(provider).(sdk.TypedModuleProvider)
	if !ok {
		t.Fatal("expected typed module provider")
	}
	stepProvider, ok := any(provider).(sdk.TypedStepProvider)
	if !ok {
		t.Fatal("expected typed step provider")
	}
	contractProvider, ok := any(provider).(sdk.ContractProvider)
	if !ok {
		t.Fatal("expected contract provider")
	}

	assertStringSetContains(t, moduleProvider.TypedModuleTypes(), []string{
		"signal.persistent_custody",
		"signal.custody_store",
	})
	assertStringSetContains(t, stepProvider.TypedStepTypes(), []string{
		"step.signal_custody_create",
		"step.signal_custody_rotate",
		"step.signal_custody_restore",
		"step.signal_custody_revoke",
		"step.signal_custody_inspect",
		"step.signal_custody_attest",
		"step.signal_custody_export_request",
	})

	contractsByKey := map[string]*pb.ContractDescriptor{}
	for _, descriptor := range contractProvider.ContractRegistry().Contracts {
		switch descriptor.Kind {
		case pb.ContractKind_CONTRACT_KIND_MODULE:
			contractsByKey["module:"+descriptor.ModuleType] = descriptor
		case pb.ContractKind_CONTRACT_KIND_STEP:
			contractsByKey["step:"+descriptor.StepType] = descriptor
		}
	}
	for _, key := range []string{
		"module:signal.persistent_custody",
		"module:signal.custody_store",
		"step:step.signal_custody_create",
		"step:step.signal_custody_rotate",
		"step:step.signal_custody_restore",
		"step:step.signal_custody_revoke",
		"step:step.signal_custody_inspect",
		"step:step.signal_custody_attest",
		"step:step.signal_custody_export_request",
	} {
		if _, ok := contractsByKey[key]; !ok {
			t.Fatalf("missing contract %s", key)
		}
	}
}

func TestProviderContractsDeclareServiceOperationContracts(t *testing.T) {
	provider := NewSignalProvider()
	moduleProvider, ok := any(provider).(sdk.TypedModuleProvider)
	if !ok {
		t.Fatal("expected typed module provider")
	}
	stepProvider, ok := any(provider).(sdk.TypedStepProvider)
	if !ok {
		t.Fatal("expected typed step provider")
	}
	contractProvider, ok := any(provider).(sdk.ContractProvider)
	if !ok {
		t.Fatal("expected contract provider")
	}

	assertStringSetContains(t, moduleProvider.TypedModuleTypes(), []string{
		"signal.live_policy",
		"signal.service_transport",
		"signal.persistent_custody",
	})
	assertStringSetContains(t, stepProvider.TypedStepTypes(), []string{
		"step.signal_service_register_prepare",
		"step.signal_service_link_prepare",
		"step.signal_service_send_prepare",
		"step.signal_service_receive_admit",
		"step.signal_service_challenge_respond",
		"step.signal_username_proof_prepare",
		"step.signal_backup_manifest_verify",
		"step.signal_backup_auth_prepare",
		"step.signal_service_approval_validate",
		"step.signal_service_live_submit",
	})

	contractsByKey := map[string]*pb.ContractDescriptor{}
	for _, descriptor := range contractProvider.ContractRegistry().Contracts {
		switch descriptor.Kind {
		case pb.ContractKind_CONTRACT_KIND_MODULE:
			contractsByKey["module:"+descriptor.ModuleType] = descriptor
		case pb.ContractKind_CONTRACT_KIND_STEP:
			contractsByKey["step:"+descriptor.StepType] = descriptor
		}
	}
	for _, key := range []string{
		"module:signal.live_policy",
		"step:step.signal_service_register_prepare",
		"step:step.signal_service_link_prepare",
		"step:step.signal_service_send_prepare",
		"step:step.signal_service_receive_admit",
		"step:step.signal_service_challenge_respond",
		"step:step.signal_username_proof_prepare",
		"step:step.signal_backup_manifest_verify",
		"step:step.signal_backup_auth_prepare",
		"step:step.signal_service_approval_validate",
		"step:step.signal_service_live_submit",
	} {
		if _, ok := contractsByKey[key]; !ok {
			t.Fatalf("missing contract %s", key)
		}
	}
}

func TestLibsignalServiceGoPinnedForOperationAdapters(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if !strings.Contains(string(raw), "github.com/GoCodeAlone/libsignal-service-go v0.7.0") {
		t.Fatalf("go.mod does not pin libsignal-service-go v0.7.0:\n%s", raw)
	}
}

func contractKey(descriptor *pb.ContractDescriptor) string {
	switch descriptor.Kind {
	case pb.ContractKind_CONTRACT_KIND_MODULE:
		return "module:" + descriptor.ModuleType
	case pb.ContractKind_CONTRACT_KIND_STEP:
		return "step:" + descriptor.StepType
	default:
		return descriptor.Kind.String()
	}
}

func assertStringSet(t *testing.T, got, want []string) {
	t.Helper()
	seen := make(map[string]int, len(got))
	for _, value := range got {
		seen[value]++
	}
	for _, value := range want {
		if seen[value] != 1 {
			t.Fatalf("values = %v, want exactly one %q", got, value)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("values = %v, want %v", got, want)
	}
}

func assertStringSetContains(t *testing.T, got, want []string) {
	t.Helper()
	seen := make(map[string]int, len(got))
	for _, value := range got {
		seen[value]++
	}
	for _, value := range want {
		if seen[value] != 1 {
			t.Fatalf("values = %v, want exactly one %q", got, value)
		}
	}
}
