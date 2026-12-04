package localfixture

import (
	"net"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

func (fixture *Fixture) delivery(connection net.Conn) error {
	sequence := uint32(0x40000001)
	messageID := fixture.config.ProviderMessageID
	state := byte(2)
	receipt := "id:" + messageID + " stat:DELIVRD err:000"
	switch fixture.config.DeliveryFault {
	case DeliveryUndelivered:
		state = 5
		receipt = "id:" + messageID + " stat:UNDELIV err:001"
	case DeliveryStatusMismatch:
		state = 5
	case DeliveryWrongID:
		messageID = "999999"
	case DeliveryMalformed:
		receipt = "malformed"
	}
	pdu, err := smpp.EncodeDelivery(smpp.DeliveryPDU{Sequence: sequence, MessageID: messageID,
		SourceAddress: "fixture", DestinationAddr: "client", State: state, ReceiptText: receipt})
	if err != nil {
		return ErrProtocol
	}
	defer zero(pdu.Body)
	if fixture.config.DeliveryFault == DeliveryMalformed {
		zero(pdu.Body)
		pdu.Body = []byte{0}
	}
	if err = smpp.WritePDU(connection, pdu, fixture.config.MaxPDUBytes); err != nil {
		return err
	}
	fixture.mu.Lock()
	fixture.snapshot.DeliveryCount++
	fixture.mu.Unlock()
	expectedStatus := uint32(smpp.StatusOK)
	if fixture.config.DeliveryFault == DeliveryStatusMismatch || fixture.config.DeliveryFault == DeliveryWrongID ||
		fixture.config.DeliveryFault == DeliveryMalformed {
		expectedStatus = smpp.StatusSystemError
	}
	readResponse := func() error {
		_ = connection.SetDeadline(time.Now().Add(fixture.config.Timeout))
		response, readErr := smpp.ReadPDU(connection, fixture.config.MaxPDUBytes)
		if readErr != nil {
			return readErr
		}
		defer zero(response.Body)
		if response.CommandID != smpp.CommandDeliverSMResp || response.Sequence != sequence || len(response.Body) != 0 || response.CommandStatus != expectedStatus {
			return ErrProtocol
		}
		fixture.mu.Lock()
		fixture.snapshot.DeliveryResponseCount++
		fixture.mu.Unlock()
		return nil
	}
	if err = readResponse(); err != nil {
		return err
	}
	duplicate := fixture.config.DeliveryFault == DeliveryDuplicate
	if duplicate {
		if err = smpp.WritePDU(connection, pdu, fixture.config.MaxPDUBytes); err != nil {
			return err
		}
		fixture.mu.Lock()
		fixture.snapshot.DeliveryCount++
		fixture.mu.Unlock()
		if err = readResponse(); err != nil {
			return err
		}
	}
	normalized := ""
	if expectedStatus == smpp.StatusOK {
		normalized, _ = smppclient.NormalizeMessageID(messageID)
	}
	fixture.mu.Lock()
	fixture.snapshot.ExpectedScenarioObserved = true
	fixture.snapshot.DuplicateWireObserved = duplicate
	if expectedStatus == smpp.StatusOK && normalized != "" {
		fixture.snapshot.DeliveryIDNormalized = normalized
		fixture.snapshot.SubmitDeliveryIDBound = normalized == fixture.snapshot.ProviderIDNormalized
		fixture.snapshot.DeliverSMRespOKObserved = true
	}
	fixture.mu.Unlock()
	return nil
}
