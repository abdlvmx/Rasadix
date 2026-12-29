//go:build !standard

package edition

import "strings"

const Events = true
const ID = "events"

// The full string identifies untagged builds to offline installers. Earlier
// untagged Rasadix agents were Standard. Keep the public version label short.
var Name, _, _ = strings.Cut("Rasadix SIEM [rasadix-edition:events:v1]", " [")
