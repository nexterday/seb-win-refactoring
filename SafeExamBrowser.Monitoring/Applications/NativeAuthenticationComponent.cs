/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System.Collections.Generic;

namespace SafeExamBrowser.Monitoring.Applications
{
	/// <summary>
	/// Describes a documented Windows component which hosts a native authentication UI. A process is only ever considered to be such a
	/// component if its name, original name, location <em>and</em> verified Authenticode signature all match.
	/// </summary>
	internal class NativeAuthenticationComponent
	{
		/// <summary>
		/// The required publisher, i.e. the exact value of the organization (<c>O</c>) of the subject of the (verified) signer certificate.
		/// </summary>
		internal const string REQUIRED_PUBLISHER = "Microsoft Corporation";

		/// <summary>
		/// All components known to host native authentication UI.
		/// </summary>
		/// <remarks>
		/// Windows does not expose a stable, documented way to tell the Windows Hello, WebAuthn, credential and security key dialogs apart: they
		/// are all hosted by the credential UI broker. Any of the corresponding features thus permits the broker. The entry for the Web Account
		/// Manager is based on the location of the broker plugin within the system apps and must be confirmed on the target Windows builds.
		/// </remarks>
		internal static readonly IReadOnlyList<NativeAuthenticationComponent> Known = new List<NativeAuthenticationComponent>
		{
			new NativeAuthenticationComponent
			{
				ExecutableName = "CredentialUIBroker.exe",
				Features = new[]
				{
					NativeAuthenticationFeature.CredentialUi,
					NativeAuthenticationFeature.SecurityKeyUi,
					NativeAuthenticationFeature.WebAuthn,
					NativeAuthenticationFeature.WindowsHello
				},
				OriginalName = "CredentialUIBroker.exe",
				RelativeDirectory = "System32"
			},
			new NativeAuthenticationComponent
			{
				ExecutableName = "Microsoft.AAD.BrokerPlugin.exe",
				Features = new[] { NativeAuthenticationFeature.WebAccountManager },
				LeafDirectoryPrefix = "Microsoft.AAD.BrokerPlugin_",
				OriginalName = null,
				RelativeDirectory = "SystemApps"
			}
		};

		/// <summary>
		/// The file name of the executable.
		/// </summary>
		internal string ExecutableName { get; set; }

		/// <summary>
		/// The features which permit this component (any one of them is sufficient).
		/// </summary>
		internal NativeAuthenticationFeature[] Features { get; set; }

		/// <summary>
		/// If set, the executable must be located in a direct subdirectory of <see cref="RelativeDirectory"/> whose name starts with this
		/// prefix (e.g. versioned system app folders). Otherwise, the executable must be located directly in <see cref="RelativeDirectory"/>.
		/// </summary>
		internal string LeafDirectoryPrefix { get; set; }

		/// <summary>
		/// The required original file name, or <c>null</c> if it is not known (in which case it is not verified).
		/// </summary>
		internal string OriginalName { get; set; }

		/// <summary>
		/// The expected directory relative to the Windows directory (e.g. <c>System32</c>).
		/// </summary>
		internal string RelativeDirectory { get; set; }
	}
}
