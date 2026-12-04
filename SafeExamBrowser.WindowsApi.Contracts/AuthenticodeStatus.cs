/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

namespace SafeExamBrowser.WindowsApi.Contracts
{
	/// <summary>
	/// Defines the possible outcomes of an Authenticode verification.
	/// </summary>
	public enum AuthenticodeStatus
	{
		/// <summary>
		/// The file carries a valid signature (embedded or catalog) which has been verified by the operating system.
		/// </summary>
		Trusted,

		/// <summary>
		/// The file does not exist or could not be opened for verification.
		/// </summary>
		FileUnavailable,

		/// <summary>
		/// The file is not signed (neither embedded nor via a catalog).
		/// </summary>
		NotSigned,

		/// <summary>
		/// The file is signed, but the signature is invalid, e.g. because the file has been modified or the certificate is not trusted.
		/// </summary>
		Invalid,

		/// <summary>
		/// The verification could not be completed due to an unexpected error.
		/// </summary>
		Error
	}
}
