package core

// This file: the recipients of data of people and where they are (SPEC
// §47.5).

import (
	"context"
	"net/http"
)

// Kinds of a recipient.
const (
	RecipientApp     = "app"
	RecipientEvents  = "events"
	RecipientToken   = "token"
	RecipientHosting = "hosting"
)

// Why a recipient gets no data.
const (
	PlaceMissing = "no_place"
	PlaceUnknown = "unknown_place"
	PlaceRefused = "refused_country"
	PlaceNoBasis = "no_basis"
)

// PlaceOwn is the place on the servers of the organization.
const PlaceOwn = "own"

// Recipient is one receiver of data of people: an application, a receiver
// of events, a token of the API or the hosting provider.
type Recipient struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Title is the title of an application.
	Title string `json:"title,omitempty"`
	// Path is the table of the configuration the recipient is in; Key is
	// the key of its place, of a closed one the key to set.
	Path string `json:"path"`
	Key  string `json:"key"`
	// Location is PlaceOwn or the code of a country; Basis is the ground of
	// the transfer.
	Location string `json:"data_location"`
	Basis    string `json:"transfer_basis,omitempty"`
	// Problem is why the recipient gets nothing; "" when it gets data.
	Problem string `json:"problem,omitempty"`
	// Console: set in the console, not in the configuration file. Form: the
	// form of the application sets the place; Edit is the key the settings
	// of the console set; "" when only the file does.
	Console bool   `json:"console,omitempty"`
	Form    bool   `json:"form,omitempty"`
	Edit    string `json:"edit,omitempty"`
	// Refused counts what the closed recipient was refused.
	Refused uint64 `json:"refused,omitempty"`
}

// Recipients are the recipients of the configuration in force. Unread: the
// store is locked, so those set in the console are not among them.
type Recipients struct {
	Items  []Recipient `json:"items"`
	Unread bool        `json:"unread,omitempty"`
}

// AdminRecipients returns the recipients of data of people.
func (c *Client) AdminRecipients(ctx context.Context, who Caller) (Recipients, error) {
	var out Recipients
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/recipients", nil, &out)
}
