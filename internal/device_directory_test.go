package internal

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func TestDeviceDirectoryPublishListRevokeAndFanout(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	module, err := newDeviceDirectoryModule("devices", &contracts.DeviceDirectoryConfig{
		DirectoryRef: "devices",
		Backend:      "memory",
	})
	if err != nil {
		t.Fatalf("newDeviceDirectoryModule: %v", err)
	}
	if err := module.Init(); err != nil {
		t.Fatalf("device directory init: %v", err)
	}

	first := publishDeviceForTest(t, "devices", "account://team/a", "device://team/a/1", 1)
	second := publishDeviceForTest(t, "devices", "account://team/a", "device://team/a/2", 2)
	third := publishDeviceForTest(t, "devices", "account://team/a", "device://team/a/3", 3)
	if first.Output.GetStatus() != "active" || second.Output.GetStatus() != "active" || third.Output.GetStatus() != "active" {
		t.Fatalf("publish statuses = %q %q %q", first.Output.GetStatus(), second.Output.GetStatus(), third.Output.GetStatus())
	}

	replay, err := ExecuteSignalDevicePublish(context.Background(), sdk.TypedStepRequest[*contracts.DevicePublishConfig, *contracts.DevicePublishInput]{
		Config: &contracts.DevicePublishConfig{DirectoryRef: "devices"},
		Input: &contracts.DevicePublishInput{
			AccountRef:     "account://team/a",
			DeviceRef:      "device://team/a/1",
			IdentityRef:    "identity://team/a/1",
			DeviceId:       1,
			Bundle:         preKeyBundleForDeviceTest("identity://team/a/1", 1),
			IdempotencyKey: "publish-device://team/a/1",
			PublishedByRef: "operator://devices/test",
		},
	})
	if err != nil {
		t.Fatalf("idempotent publish replay: %v", err)
	}
	if !replay.Output.GetExisting() {
		t.Fatalf("identical publish replay did not report existing: %+v", replay.Output)
	}
	if _, err := ExecuteSignalDevicePublish(context.Background(), sdk.TypedStepRequest[*contracts.DevicePublishConfig, *contracts.DevicePublishInput]{
		Config: &contracts.DevicePublishConfig{DirectoryRef: "devices"},
		Input: &contracts.DevicePublishInput{
			AccountRef:     "account://team/a",
			DeviceRef:      "device://team/a/1",
			IdentityRef:    "identity://team/a/changed",
			DeviceId:       1,
			Bundle:         preKeyBundleForDeviceTest("identity://team/a/changed", 1),
			IdempotencyKey: "publish-device://team/a/1",
			PublishedByRef: "operator://devices/test",
		},
	}); err == nil {
		t.Fatal("mismatched same-device publish replay succeeded")
	}

	list, err := ExecuteSignalDeviceList(context.Background(), sdk.TypedStepRequest[*contracts.DeviceListConfig, *contracts.DeviceListInput]{
		Config: &contracts.DeviceListConfig{DirectoryRef: "devices", Limit: 10},
		Input:  &contracts.DeviceListInput{AccountRef: "account://team/a"},
	})
	if err != nil {
		t.Fatalf("list active devices: %v", err)
	}
	if list.Output.GetCount() != 3 {
		t.Fatalf("active device count = %d, want 3", list.Output.GetCount())
	}
	if _, err := ExecuteSignalDeviceRevoke(context.Background(), sdk.TypedStepRequest[*contracts.DeviceRevokeConfig, *contracts.DeviceRevokeInput]{
		Config: &contracts.DeviceRevokeConfig{DirectoryRef: "devices"},
		Input: &contracts.DeviceRevokeInput{
			AccountRef:      "account://team/a",
			DeviceRef:       "device://team/a/2",
			RevokedByRef:    "operator://devices/revoke",
			ReasonRef:       "reason://device/lost",
			RequestedAtUnix: 200,
		},
	}); err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	fanout, err := ExecuteSignalDeviceFanoutPrepare(context.Background(), sdk.TypedStepRequest[*contracts.DeviceFanoutPrepareConfig, *contracts.DeviceFanoutPrepareInput]{
		Config: &contracts.DeviceFanoutPrepareConfig{DirectoryRef: "devices", Limit: 10},
		Input:  &contracts.DeviceFanoutPrepareInput{AccountRef: "account://team/a", MessageRef: "message://fanout/1"},
	})
	if err != nil {
		t.Fatalf("fanout prepare: %v", err)
	}
	if fanout.Output.GetRecipientCount() != 2 {
		t.Fatalf("fanout recipient count = %d, want 2", fanout.Output.GetRecipientCount())
	}
	for _, recipient := range fanout.Output.GetRecipients() {
		if recipient.GetDeviceRef() == "device://team/a/2" {
			t.Fatalf("revoked device was included in fanout: %+v", fanout.Output)
		}
		if recipient.GetBundle() == nil || recipient.GetRecipientRef() == "" {
			t.Fatalf("fanout recipient missing bundle/ref: %+v", recipient)
		}
	}
}

func TestDeviceDirectoryLocalFileRestartCorruptAndRedaction(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	dir := t.TempDir()
	storagePath := filepath.Join(dir, "devices.json")
	cfg := &contracts.DeviceDirectoryConfig{
		DirectoryRef:        "devices-file",
		Backend:             "local_file",
		StoragePath:         storagePath,
		AllowLocalFile:      true,
		RedactionAuditToken: "credential://must-not-persist",
	}
	first, err := newDeviceDirectoryModule("devices-file", cfg)
	if err != nil {
		t.Fatalf("new local_file directory: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("init first local_file directory: %v", err)
	}
	publishDeviceForTest(t, "devices-file", "account://team/file", "device://team/file/1", 1)
	raw, err := os.ReadFile(storagePath)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	for _, marker := range [][]byte{
		[]byte("private workflow message"),
		[]byte("private_key"),
		[]byte("custody://"),
		[]byte("authz://"),
		[]byte("credential://must-not-persist"),
	} {
		if bytes.Contains(raw, marker) {
			t.Fatalf("device directory snapshot leaked %q: %s", marker, raw)
		}
	}

	second, err := newDeviceDirectoryModule("devices-file-restart", cfg)
	if err != nil {
		t.Fatalf("new restart directory: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("restart init: %v", err)
	}
	list, err := ExecuteSignalDeviceList(context.Background(), sdk.TypedStepRequest[*contracts.DeviceListConfig, *contracts.DeviceListInput]{
		Config: &contracts.DeviceListConfig{DirectoryRef: "devices-file"},
		Input:  &contracts.DeviceListInput{AccountRef: "account://team/file"},
	})
	if err != nil {
		t.Fatalf("list after restart: %v", err)
	}
	if list.Output.GetCount() != 1 {
		t.Fatalf("restart count = %d, want 1", list.Output.GetCount())
	}

	if err := os.WriteFile(storagePath, []byte(`{"schema_version":999,"checksum":"bad","state":{}}`), 0o600); err != nil {
		t.Fatalf("write corrupt snapshot: %v", err)
	}
	corrupt, err := newDeviceDirectoryModule("devices-file-corrupt", cfg)
	if err != nil {
		t.Fatalf("new corrupt directory: %v", err)
	}
	if err := corrupt.Init(); err == nil || !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("corrupt snapshot init error = %v, want fail-closed snapshot rejection", err)
	}
}

func publishDeviceForTest(t *testing.T, directoryRef, accountRef, deviceRef string, deviceID uint32) *sdk.TypedStepResult[*contracts.DevicePublishOutput] {
	t.Helper()
	result, err := ExecuteSignalDevicePublish(context.Background(), sdk.TypedStepRequest[*contracts.DevicePublishConfig, *contracts.DevicePublishInput]{
		Config: &contracts.DevicePublishConfig{DirectoryRef: directoryRef},
		Input: &contracts.DevicePublishInput{
			AccountRef:     accountRef,
			DeviceRef:      deviceRef,
			IdentityRef:    "identity://" + sanitizeEnvelopeRefPart(deviceRef),
			DeviceId:       deviceID,
			Bundle:         preKeyBundleForDeviceTest("identity://"+sanitizeEnvelopeRefPart(deviceRef), deviceID),
			IdempotencyKey: "publish-" + deviceRef,
			PublishedByRef: "operator://devices/test",
		},
	})
	if err != nil {
		t.Fatalf("publish device fixture: %v", err)
	}
	return result
}

func preKeyBundleForDeviceTest(identityRef string, deviceID uint32) *contracts.PreKeyBundle {
	return &contracts.PreKeyBundle{
		IdentityRef:           identityRef,
		LocalId:               "local-" + sanitizeEnvelopeRefPart(identityRef),
		DeviceId:              deviceID,
		RegistrationId:        1000 + deviceID,
		PreKeyId:              2000 + deviceID,
		PreKey:                "pre-key-public-" + sanitizeEnvelopeRefPart(identityRef),
		SignedPreKeyId:        3000 + deviceID,
		SignedPreKey:          "signed-pre-key-public-" + sanitizeEnvelopeRefPart(identityRef),
		SignedPreKeySignature: "signed-pre-key-signature-" + sanitizeEnvelopeRefPart(identityRef),
		IdentityKey:           "identity-public-key-" + sanitizeEnvelopeRefPart(identityRef),
	}
}
