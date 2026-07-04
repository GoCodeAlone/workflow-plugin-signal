package internal

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/GoCodeAlone/libsignal-go/curve"
	"github.com/GoCodeAlone/libsignal-go/protocol"
	"github.com/GoCodeAlone/libsignal-go/sealedsender"
	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func ExecuteSignalSenderCertificateIssue(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.SenderCertificateIssueConfig, *contracts.SenderCertificateIssueInput],
) (*sdk.TypedStepResult[*contracts.SenderCertificateIssueOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal sender certificate issue: missing input")
	}
	local, err := lookupSignalIdentity(firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()))
	if err != nil {
		return nil, fmt.Errorf("signal sender certificate issue: %w", err)
	}
	ttlSeconds := firstNonZeroInt64(req.Input.GetTtlSeconds(), req.Config.GetTtlSeconds(), 24*60*60)
	if ttlSeconds <= 0 {
		return nil, fmt.Errorf("signal sender certificate issue: ttl_seconds must be positive")
	}
	serverKeyID := firstNonZero(req.Input.GetServerKeyId(), req.Config.GetServerKeyId(), 1)
	senderUUID := firstNonEmpty(req.Input.GetSenderUuid(), req.Config.GetSenderUuid(), local.localID)
	if senderUUID == "" {
		return nil, fmt.Errorf("signal sender certificate issue: sender_uuid is required")
	}
	var senderE164 *string
	if e164 := firstNonEmpty(req.Input.GetSenderE164(), req.Config.GetSenderE164()); e164 != "" {
		senderE164 = &e164
	}

	trustRoot, err := curve.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signal sender certificate issue: trust root: %w", err)
	}
	serverKey, err := curve.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signal sender certificate issue: server key: %w", err)
	}
	serverCert, err := sealedsender.NewServerCertificate(serverKeyID, serverKey.PublicKey, trustRoot.PrivateKey, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signal sender certificate issue: server certificate: %w", err)
	}
	expiresAt := time.Now().UTC().Add(time.Duration(ttlSeconds) * time.Second)
	senderCert, err := sealedsender.NewSenderCertificate(
		senderUUID,
		senderE164,
		local.identity.PublicKey,
		local.deviceID,
		expiresAt,
		serverCert,
		serverKey.PrivateKey,
		rand.Reader,
	)
	if err != nil {
		return nil, fmt.Errorf("signal sender certificate issue: sender certificate: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.SenderCertificateIssueOutput]{
		Output: &contracts.SenderCertificateIssueOutput{
			TrustRootPublicKey: trustRoot.PublicKey.Serialize(),
			ServerCertificate:  serverCert.Serialized(),
			SenderCertificate:  senderCert.Serialized(),
			SenderId:           senderUUID,
			SenderDeviceId:     local.deviceID,
			ExpiresAtUnix:      expiresAt.Unix(),
		},
	}, nil
}

func ExecuteSignalSenderSeal(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.SenderSealConfig, *contracts.SenderSealInput],
) (*sdk.TypedStepResult[*contracts.SenderSealOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal sender seal: missing input")
	}
	local, err := lookupSignalIdentity(firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()))
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: %w", err)
	}
	envelope := req.Input.GetEnvelope()
	if envelope == nil {
		return nil, fmt.Errorf("signal sender seal: envelope is required")
	}
	senderCert, err := sealedsender.DeserializeSenderCertificate(req.Input.GetSenderCertificate())
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: sender_certificate: %w", err)
	}
	if !senderCert.Key().Equal(local.identity.PublicKey) {
		return nil, fmt.Errorf("signal sender seal: sender certificate does not match identity_ref")
	}
	recipientIdentity, err := decodePublicKey(req.Input.GetRecipientIdentityKey())
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: recipient_identity_key: %w", err)
	}
	msgType, err := sealedSenderMessageType(envelope.GetMessageType())
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: %w", err)
	}
	hint, err := sealedSenderContentHint(firstNonEmpty(req.Input.GetContentHint(), req.Config.GetContentHint()))
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: %w", err)
	}
	version := firstNonEmpty(req.Input.GetVersion(), req.Config.GetVersion(), "v1")
	if version != "v1" && version != "1" {
		return nil, fmt.Errorf("signal sender seal: unsupported version %q", version)
	}
	usmc, err := sealedsender.NewUnidentifiedSenderMessageContent(
		msgType,
		senderCert,
		envelope.GetCiphertext(),
		hint,
		req.Input.GetGroupId(),
	)
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: usmc: %w", err)
	}
	sealed, err := sealedsender.SealV1(usmc, local.identity, recipientIdentity, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signal sender seal: seal v1: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.SenderSealOutput]{
		Output: &contracts.SenderSealOutput{
			SealedMessage: &contracts.SealedSenderMessage{
				RecipientId:       envelope.GetRecipientId(),
				RecipientDeviceId: envelope.GetRecipientDeviceId(),
				Version:           "v1",
				ContentHint:       hint.String(),
				SealedMessage:     sealed,
			},
			SealedMessageSize: uint32(len(sealed)),
		},
	}, nil
}

func ExecuteSignalSenderUnseal(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput],
) (*sdk.TypedStepResult[*contracts.SenderUnsealOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal sender unseal: missing input")
	}
	requiredPrincipal := req.Config.GetRequiredPrincipal()
	if requiredPrincipal != "" && req.Input.GetPrincipal() != requiredPrincipal {
		return senderUnsealDenied("principal is not authorized"), nil
	}
	local, err := lookupSignalIdentity(firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()))
	if err != nil {
		return nil, fmt.Errorf("signal sender unseal: %w", err)
	}
	sealed := req.Input.GetSealedMessage()
	if sealed == nil {
		return nil, fmt.Errorf("signal sender unseal: sealed_message is required")
	}
	if sealed.GetRecipientId() != local.localID || sealed.GetRecipientDeviceId() != local.deviceID {
		return nil, fmt.Errorf("signal sender unseal: sealed_message recipient does not match identity_ref")
	}
	trustRoot, err := curve.DeserializePublicKey(req.Input.GetTrustRootPublicKey())
	if err != nil {
		return nil, fmt.Errorf("signal sender unseal: trust_root_public_key: %w", err)
	}
	usmc, err := sealedsender.DecryptToUSMCAndValidate(sealed.GetSealedMessage(), local.identity, trustRoot, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("signal sender unseal: decrypt/validate: %w", err)
	}
	messageType, err := sealedSenderEnvelopeMessageType(usmc.MessageType())
	if err != nil {
		return nil, fmt.Errorf("signal sender unseal: %w", err)
	}
	sender := usmc.Sender()
	groupID, _ := usmc.GroupID()
	envelope := &contracts.SignalEnvelope{
		SenderId:          sender.SenderUUID(),
		SenderDeviceId:    sender.SenderDeviceID(),
		RecipientId:       sealed.GetRecipientId(),
		RecipientDeviceId: sealed.GetRecipientDeviceId(),
		MessageType:       messageType,
		Ciphertext:        usmc.Contents(),
	}
	return &sdk.TypedStepResult[*contracts.SenderUnsealOutput]{
		Output: &contracts.SenderUnsealOutput{
			Envelope:          envelope,
			SenderId:          sender.SenderUUID(),
			SenderDeviceId:    sender.SenderDeviceID(),
			ContentHint:       usmc.ContentHint().String(),
			GroupId:           groupID,
			SenderCertificate: sender.Serialized(),
		},
	}, nil
}

func senderUnsealDenied(message string) *sdk.TypedStepResult[*contracts.SenderUnsealOutput] {
	return &sdk.TypedStepResult[*contracts.SenderUnsealOutput]{
		Output: &contracts.SenderUnsealOutput{
			Denied: true,
			Error:  message,
		},
	}
}

func sealedSenderMessageType(value string) (uint8, error) {
	switch value {
	case "signal":
		return protocol.MessageTypeWhisper, nil
	case "prekey":
		return protocol.MessageTypePreKey, nil
	default:
		return 0, fmt.Errorf("unsupported message_type %q", value)
	}
}

func sealedSenderEnvelopeMessageType(value uint8) (string, error) {
	switch value {
	case protocol.MessageTypeWhisper:
		return "signal", nil
	case protocol.MessageTypePreKey:
		return "prekey", nil
	default:
		return "", fmt.Errorf("unsupported sealed sender message type %d", value)
	}
}

func sealedSenderContentHint(value string) (sealedsender.ContentHint, error) {
	switch strings.ToLower(value) {
	case "", "default":
		return sealedsender.ContentHintDefault, nil
	case "resendable":
		return sealedsender.ContentHintResendable, nil
	case "implicit":
		return sealedsender.ContentHintImplicit, nil
	default:
		return 0, fmt.Errorf("unsupported content_hint %q", value)
	}
}

func firstNonZeroInt64(values ...int64) int64 {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}
