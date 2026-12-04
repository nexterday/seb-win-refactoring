/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

namespace SafeExamBrowser.Monitoring.Applications
{
	/// <summary>
	/// The native Windows authentication features which can be permitted individually.
	/// </summary>
	internal enum NativeAuthenticationFeature
	{
		CredentialUi,
		SecurityKeyUi,
		WebAccountManager,
		WebAuthn,
		WindowsHello
	}
}
