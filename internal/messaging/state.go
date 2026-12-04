package messaging

type MessageState string

const (
	MessageAccepted            MessageState = "ACCEPTED"
	MessageValidated           MessageState = "VALIDATED"
	MessageInvalid             MessageState = "INVALID"
	MessageCleared             MessageState = "CLEARED"
	MessageBlocked             MessageState = "BLOCKED"
	MessageQuoted              MessageState = "QUOTED"
	MessageNoRoute             MessageState = "NO_ROUTE"
	MessageFunded              MessageState = "FUNDED"
	MessageInsufficientBalance MessageState = "INSUFFICIENT_BALANCE"
	MessageDispatchReady       MessageState = "DISPATCH_READY"
	MessageCancelled           MessageState = "CANCELLED"
	MessageRevoked             MessageState = "REVOKED"
	MessageSubmitting          MessageState = "SUBMITTING"
	MessageRetryPending        MessageState = "RETRY_PENDING"
	MessageFailed              MessageState = "FAILED"
	MessageAcceptedByProvider  MessageState = "ACCEPTED_BY_PROVIDER"
	MessageDelivered           MessageState = "DELIVERED"
	MessageUndelivered         MessageState = "UNDELIVERED"
	MessageExpired             MessageState = "EXPIRED"
	MessageRejectedByProvider  MessageState = "REJECTED_BY_PROVIDER"
	MessageDLRTimeout          MessageState = "DLR_TIMEOUT"
)

var messageTransitions = map[MessageState]map[MessageState]struct{}{
	MessageAccepted:           setStates(MessageValidated, MessageInvalid),
	MessageValidated:          setStates(MessageCleared, MessageBlocked),
	MessageCleared:            setStates(MessageQuoted, MessageNoRoute),
	MessageQuoted:             setStates(MessageFunded, MessageInsufficientBalance),
	MessageFunded:             setStates(MessageDispatchReady, MessageCancelled, MessageRevoked),
	MessageDispatchReady:      setStates(MessageSubmitting, MessageCancelled, MessageRevoked),
	MessageSubmitting:         setStates(MessageAcceptedByProvider, MessageRetryPending, MessageFailed),
	MessageRetryPending:       setStates(MessageSubmitting, MessageFailed, MessageCancelled, MessageRevoked),
	MessageAcceptedByProvider: setStates(MessageDelivered, MessageUndelivered, MessageExpired, MessageRejectedByProvider, MessageDLRTimeout),
}

func CanTransitionMessage(from, to MessageState) bool {
	_, ok := messageTransitions[from][to]
	return ok
}

func TransitionMessage(from, to MessageState) (MessageState, error) {
	if !CanTransitionMessage(from, to) {
		return from, ErrInvalidTransition
	}
	return to, nil
}

type AttemptState string

const (
	AttemptCreated      AttemptState = "CREATED"
	AttemptSubmitting   AttemptState = "SUBMITTING"
	AttemptAccepted     AttemptState = "ACCEPTED"
	AttemptRejected     AttemptState = "REJECTED"
	AttemptRetryPending AttemptState = "RETRY_PENDING"
	AttemptAmbiguous    AttemptState = "AMBIGUOUS"
	AttemptReconciling  AttemptState = "RECONCILING"
	AttemptReconciled   AttemptState = "RECONCILED"
	AttemptFailed       AttemptState = "FAILED"
)

var attemptTransitions = map[AttemptState]map[AttemptState]struct{}{
	AttemptCreated:      setAttempts(AttemptSubmitting),
	AttemptSubmitting:   setAttempts(AttemptAccepted, AttemptRejected, AttemptRetryPending, AttemptAmbiguous, AttemptFailed),
	AttemptRetryPending: setAttempts(AttemptSubmitting, AttemptFailed),
	AttemptAmbiguous:    setAttempts(AttemptReconciling),
	AttemptReconciling:  setAttempts(AttemptReconciled, AttemptAmbiguous, AttemptFailed),
}

func TransitionAttempt(from, to AttemptState) (AttemptState, error) {
	if _, ok := attemptTransitions[from][to]; !ok {
		return from, ErrInvalidTransition
	}
	return to, nil
}

func setStates(states ...MessageState) map[MessageState]struct{} {
	result := make(map[MessageState]struct{}, len(states))
	for _, state := range states {
		result[state] = struct{}{}
	}
	return result
}

func setAttempts(states ...AttemptState) map[AttemptState]struct{} {
	result := make(map[AttemptState]struct{}, len(states))
	for _, state := range states {
		result[state] = struct{}{}
	}
	return result
}
