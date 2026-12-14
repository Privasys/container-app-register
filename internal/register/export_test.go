// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

// SetListCap lowers the listing cap for a test, and returns the restore.
func SetListCap(n int) func() {
	was := listCap
	listCap = n
	return func() { listCap = was }
}
