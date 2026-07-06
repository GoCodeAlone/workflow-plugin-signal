package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const (
	deviceDirectoryBackendMemory    = "memory"
	deviceDirectoryBackendLocalFile = "local_file"
	deviceDirectorySchemaVersion    = 1
	defaultDeviceDirectoryLimit     = 100
)

type deviceDirectoryModule struct {
	lifecycleModule
	name      string
	config    *contracts.DeviceDirectoryConfig
	directory *deviceDirectory
}

type deviceDirectory struct {
	mu      sync.Mutex
	ref     string
	backend string
	path    string
	records map[string]*contracts.DeviceRecord
}

type deviceDirectorySnapshot struct {
	SchemaVersion int                                `json:"schema_version"`
	DirectoryRef  string                             `json:"directory_ref"`
	Checksum      string                             `json:"checksum"`
	Records       map[string]*contracts.DeviceRecord `json:"records"`
}

var (
	signalDeviceDirectoriesMu sync.RWMutex
	signalDeviceDirectories   = map[string]*deviceDirectory{}
)

func newDeviceDirectoryModule(name string, cfg *contracts.DeviceDirectoryConfig) (*deviceDirectoryModule, error) {
	if cfg == nil {
		cfg = &contracts.DeviceDirectoryConfig{}
	}
	backend := cfg.GetBackend()
	if backend == "" {
		backend = deviceDirectoryBackendMemory
		cfg.Backend = backend
	}
	switch backend {
	case deviceDirectoryBackendMemory:
	case deviceDirectoryBackendLocalFile:
		if !cfg.GetAllowLocalFile() {
			return nil, fmt.Errorf("signal device directory: local_file backend requires explicit opt-in")
		}
		if cfg.GetStoragePath() == "" {
			return nil, fmt.Errorf("signal device directory: storage_path is required")
		}
	default:
		return nil, fmt.Errorf("signal device directory: unsupported backend %q", backend)
	}
	return &deviceDirectoryModule{name: name, config: cfg}, nil
}

func (m *deviceDirectoryModule) Init() error {
	directory := &deviceDirectory{
		ref:     firstNonEmpty(m.config.GetDirectoryRef(), m.name),
		backend: m.config.GetBackend(),
		path:    m.config.GetStoragePath(),
		records: map[string]*contracts.DeviceRecord{},
	}
	if directory.backend == deviceDirectoryBackendLocalFile {
		if err := directory.load(); err != nil {
			return err
		}
	}
	m.directory = directory
	signalDeviceDirectoriesMu.Lock()
	signalDeviceDirectories[m.name] = directory
	if directory.ref != "" {
		signalDeviceDirectories[directory.ref] = directory
	}
	signalDeviceDirectoriesMu.Unlock()
	return nil
}

func (m *deviceDirectoryModule) Stop(context.Context) error {
	if m.directory == nil {
		return nil
	}
	signalDeviceDirectoriesMu.Lock()
	for ref, directory := range signalDeviceDirectories {
		if directory == m.directory {
			delete(signalDeviceDirectories, ref)
		}
	}
	signalDeviceDirectoriesMu.Unlock()
	return nil
}

func lookupDeviceDirectory(ref string) (*deviceDirectory, error) {
	if ref == "" {
		return nil, fmt.Errorf("signal device directory: directory_ref is required")
	}
	signalDeviceDirectoriesMu.RLock()
	directory := signalDeviceDirectories[ref]
	signalDeviceDirectoriesMu.RUnlock()
	if directory == nil {
		return nil, fmt.Errorf("signal device directory: %q is not registered", ref)
	}
	return directory, nil
}

func ExecuteSignalDevicePublish(_ context.Context, req sdk.TypedStepRequest[*contracts.DevicePublishConfig, *contracts.DevicePublishInput]) (*sdk.TypedStepResult[*contracts.DevicePublishOutput], error) {
	directory, err := lookupDeviceDirectory(firstNonEmpty(req.Input.GetDirectoryRef(), req.Config.GetDirectoryRef()))
	if err != nil {
		return nil, err
	}
	record, existing, err := directory.publish(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.DevicePublishOutput]{
		Output: &contracts.DevicePublishOutput{
			DirectoryRef: directory.ref,
			AccountRef:   record.GetAccountRef(),
			DeviceRef:    record.GetDeviceRef(),
			IdentityRef:  record.GetIdentityRef(),
			DeviceId:     record.GetDeviceId(),
			Status:       record.GetStatus(),
			Existing:     existing,
			RecordRef:    deviceRecordRef(record.GetAccountRef(), record.GetDeviceRef()),
			Bundle:       clonePreKeyBundle(record.GetBundle()),
		},
	}, nil
}

func ExecuteSignalDeviceList(_ context.Context, req sdk.TypedStepRequest[*contracts.DeviceListConfig, *contracts.DeviceListInput]) (*sdk.TypedStepResult[*contracts.DeviceListOutput], error) {
	directory, err := lookupDeviceDirectory(firstNonEmpty(req.Input.GetDirectoryRef(), req.Config.GetDirectoryRef()))
	if err != nil {
		return nil, err
	}
	limit := firstNonZero(req.Input.GetLimit(), req.Config.GetLimit())
	records, truncated := directory.list(req.Input.GetAccountRef(), firstNonEmpty(req.Input.GetStatus(), "active"), limit)
	return &sdk.TypedStepResult[*contracts.DeviceListOutput]{
		Output: &contracts.DeviceListOutput{Devices: records, Count: uint32(len(records)), Truncated: truncated},
	}, nil
}

func ExecuteSignalDeviceRevoke(_ context.Context, req sdk.TypedStepRequest[*contracts.DeviceRevokeConfig, *contracts.DeviceRevokeInput]) (*sdk.TypedStepResult[*contracts.DeviceRevokeOutput], error) {
	directory, err := lookupDeviceDirectory(firstNonEmpty(req.Input.GetDirectoryRef(), req.Config.GetDirectoryRef()))
	if err != nil {
		return nil, err
	}
	record, err := directory.revoke(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.DeviceRevokeOutput]{
		Output: &contracts.DeviceRevokeOutput{
			AccountRef:   record.GetAccountRef(),
			DeviceRef:    record.GetDeviceRef(),
			Status:       record.GetStatus(),
			RevokedByRef: record.GetRevokedByRef(),
			ReasonRef:    record.GetReasonRef(),
		},
	}, nil
}

func ExecuteSignalDeviceFanoutPrepare(_ context.Context, req sdk.TypedStepRequest[*contracts.DeviceFanoutPrepareConfig, *contracts.DeviceFanoutPrepareInput]) (*sdk.TypedStepResult[*contracts.DeviceFanoutPrepareOutput], error) {
	directory, err := lookupDeviceDirectory(firstNonEmpty(req.Input.GetDirectoryRef(), req.Config.GetDirectoryRef()))
	if err != nil {
		return nil, err
	}
	limit := firstNonZero(req.Input.GetLimit(), req.Config.GetLimit())
	records, _ := directory.list(req.Input.GetAccountRef(), "active", limit)
	recipients := make([]*contracts.DeviceFanoutRecipient, 0, len(records))
	for _, record := range records {
		recipients = append(recipients, &contracts.DeviceFanoutRecipient{
			AccountRef:   record.GetAccountRef(),
			DeviceRef:    record.GetDeviceRef(),
			RecipientRef: record.GetAccountRef() + "#" + record.GetDeviceRef(),
			IdentityRef:  record.GetIdentityRef(),
			DeviceId:     record.GetDeviceId(),
			Bundle:       clonePreKeyBundle(record.GetBundle()),
		})
	}
	return &sdk.TypedStepResult[*contracts.DeviceFanoutPrepareOutput]{
		Output: &contracts.DeviceFanoutPrepareOutput{
			Recipients:     recipients,
			RecipientCount: uint32(len(recipients)),
			MessageRef:     req.Input.GetMessageRef(),
		},
	}, nil
}

func (d *deviceDirectory) publish(in *contracts.DevicePublishInput) (*contracts.DeviceRecord, bool, error) {
	if in.GetAccountRef() == "" {
		return nil, false, fmt.Errorf("signal device publish: account_ref is required")
	}
	if in.GetDeviceRef() == "" {
		return nil, false, fmt.Errorf("signal device publish: device_ref is required")
	}
	if in.GetIdentityRef() == "" {
		return nil, false, fmt.Errorf("signal device publish: identity_ref is required")
	}
	if in.GetBundle() == nil {
		return nil, false, fmt.Errorf("signal device publish: bundle is required")
	}
	key := deviceDirectoryKey(in.GetAccountRef(), in.GetDeviceRef())
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	candidate := &contracts.DeviceRecord{
		AccountRef:    in.GetAccountRef(),
		DeviceRef:     in.GetDeviceRef(),
		IdentityRef:   in.GetIdentityRef(),
		DeviceId:      in.GetDeviceId(),
		Bundle:        clonePreKeyBundle(in.GetBundle()),
		Status:        "active",
		CreatedAtUnix: now,
		UpdatedAtUnix: now,
		MetadataRefs:  append([]string(nil), in.GetMetadataRefs()...),
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	before := cloneDeviceRecords(d.records)
	if existing := d.records[key]; existing != nil {
		if !deviceRecordPublishMatches(existing, candidate) {
			return nil, false, fmt.Errorf("signal device publish: idempotent replay mismatch for %q", in.GetDeviceRef())
		}
		return cloneDeviceRecord(existing), true, nil
	}
	d.records[key] = candidate
	if err := d.persistLocked(); err != nil {
		d.records = before
		return nil, false, err
	}
	return cloneDeviceRecord(candidate), false, nil
}

func (d *deviceDirectory) list(accountRef, status string, limit uint32) ([]*contracts.DeviceRecord, bool) {
	if limit == 0 {
		limit = defaultDeviceDirectoryLimit
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	records := make([]*contracts.DeviceRecord, 0, len(d.records))
	for _, record := range d.records {
		if accountRef != "" && record.GetAccountRef() != accountRef {
			continue
		}
		if status != "" && record.GetStatus() != status {
			continue
		}
		records = append(records, cloneDeviceRecord(record))
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].GetAccountRef() != records[j].GetAccountRef() {
			return records[i].GetAccountRef() < records[j].GetAccountRef()
		}
		return records[i].GetDeviceRef() < records[j].GetDeviceRef()
	})
	truncated := uint32(len(records)) > limit
	if truncated {
		records = records[:limit]
	}
	return records, truncated
}

func (d *deviceDirectory) revoke(in *contracts.DeviceRevokeInput) (*contracts.DeviceRecord, error) {
	if in.GetAccountRef() == "" {
		return nil, fmt.Errorf("signal device revoke: account_ref is required")
	}
	if in.GetDeviceRef() == "" {
		return nil, fmt.Errorf("signal device revoke: device_ref is required")
	}
	if err := requireShapedEnvelopeOperatorRef("signal device revoke", "revoked_by_ref", in.GetRevokedByRef()); err != nil {
		return nil, err
	}
	if err := requireShapedEnvelopeOperatorRef("signal device revoke", "reason_ref", in.GetReasonRef()); err != nil {
		return nil, err
	}
	key := deviceDirectoryKey(in.GetAccountRef(), in.GetDeviceRef())
	d.mu.Lock()
	defer d.mu.Unlock()
	record := d.records[key]
	if record == nil {
		return nil, fmt.Errorf("signal device revoke: %q is not registered", in.GetDeviceRef())
	}
	before := cloneDeviceRecords(d.records)
	record.Status = "revoked"
	record.RevokedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.UpdatedAtUnix = record.GetRevokedAtUnix()
	record.RevokedByRef = in.GetRevokedByRef()
	record.ReasonRef = in.GetReasonRef()
	if err := d.persistLocked(); err != nil {
		d.records = before
		return nil, err
	}
	return cloneDeviceRecord(record), nil
}

func (d *deviceDirectory) load() error {
	raw, err := os.ReadFile(d.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("signal device directory: read snapshot: %w", err)
	}
	var snapshot deviceDirectorySnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return fmt.Errorf("signal device directory: decode snapshot: %w", err)
	}
	if snapshot.SchemaVersion != deviceDirectorySchemaVersion {
		return fmt.Errorf("signal device directory: unsupported snapshot schema_version %d", snapshot.SchemaVersion)
	}
	if snapshot.DirectoryRef != d.ref {
		return fmt.Errorf("signal device directory: snapshot directory_ref mismatch")
	}
	checksum, err := deviceDirectoryChecksum(snapshot.DirectoryRef, snapshot.Records)
	if err != nil {
		return err
	}
	if snapshot.Checksum == "" || snapshot.Checksum != checksum {
		return fmt.Errorf("signal device directory: snapshot checksum mismatch")
	}
	d.records = cloneDeviceRecords(snapshot.Records)
	return nil
}

func (d *deviceDirectory) persistLocked() error {
	if d.backend != deviceDirectoryBackendLocalFile {
		return nil
	}
	records := cloneDeviceRecords(d.records)
	checksum, err := deviceDirectoryChecksum(d.ref, records)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(deviceDirectorySnapshot{
		SchemaVersion: deviceDirectorySchemaVersion,
		DirectoryRef:  d.ref,
		Checksum:      checksum,
		Records:       records,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("signal device directory: encode snapshot: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return fmt.Errorf("signal device directory: create snapshot dir: %w", err)
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("signal device directory: write snapshot temp: %w", err)
	}
	if err := os.Rename(tmp, d.path); err != nil {
		return fmt.Errorf("signal device directory: replace snapshot: %w", err)
	}
	return nil
}

func deviceDirectoryChecksum(ref string, records map[string]*contracts.DeviceRecord) (string, error) {
	raw, err := json.Marshal(struct {
		DirectoryRef string                             `json:"directory_ref"`
		Records      map[string]*contracts.DeviceRecord `json:"records"`
	}{DirectoryRef: ref, Records: records})
	if err != nil {
		return "", fmt.Errorf("signal device directory: checksum snapshot: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func deviceRecordPublishMatches(existing, candidate *contracts.DeviceRecord) bool {
	if existing.GetAccountRef() != candidate.GetAccountRef() ||
		existing.GetDeviceRef() != candidate.GetDeviceRef() ||
		existing.GetIdentityRef() != candidate.GetIdentityRef() ||
		existing.GetDeviceId() != candidate.GetDeviceId() ||
		existing.GetStatus() != "active" {
		return false
	}
	existingHash, err := hashPreKeyBundle(existing.GetBundle())
	if err != nil {
		return false
	}
	candidateHash, err := hashPreKeyBundle(candidate.GetBundle())
	if err != nil {
		return false
	}
	return existingHash == candidateHash
}

func deviceDirectoryKey(accountRef, deviceRef string) string {
	return accountRef + "\x00" + deviceRef
}

func deviceRecordRef(accountRef, deviceRef string) string {
	return "signal-device://" + sanitizeEnvelopeRefPart(accountRef) + "/" + sanitizeEnvelopeRefPart(deviceRef)
}

func cloneDeviceRecords(in map[string]*contracts.DeviceRecord) map[string]*contracts.DeviceRecord {
	out := make(map[string]*contracts.DeviceRecord, len(in))
	for key, record := range in {
		out[key] = cloneDeviceRecord(record)
	}
	return out
}

func cloneDeviceRecord(in *contracts.DeviceRecord) *contracts.DeviceRecord {
	if in == nil {
		return nil
	}
	return &contracts.DeviceRecord{
		AccountRef:    in.GetAccountRef(),
		DeviceRef:     in.GetDeviceRef(),
		IdentityRef:   in.GetIdentityRef(),
		DeviceId:      in.GetDeviceId(),
		Bundle:        clonePreKeyBundle(in.GetBundle()),
		Status:        in.GetStatus(),
		CreatedAtUnix: in.GetCreatedAtUnix(),
		UpdatedAtUnix: in.GetUpdatedAtUnix(),
		RevokedAtUnix: in.GetRevokedAtUnix(),
		RevokedByRef:  in.GetRevokedByRef(),
		ReasonRef:     in.GetReasonRef(),
		MetadataRefs:  append([]string(nil), in.GetMetadataRefs()...),
	}
}
