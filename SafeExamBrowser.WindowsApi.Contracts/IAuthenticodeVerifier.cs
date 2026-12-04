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
	/// Verifies the Authenticode signature of files. In contrast to merely reading the certificate embedded in a file, the verification is
	/// performed by the operating system (<c>WinVerifyTrust</c>) and thus also detects spoofed or tampered signatures.
	/// </summary>
	public interface IAuthenticodeVerifier
	{
		/// <summary>
		/// Verifies the Authenticode signature of the file at the specified path, considering embedded signatures as well as Windows catalogs.
		/// This method never throws; any failure results in a result which is not trusted.
		/// </summary>
		AuthenticodeResult Verify(string filePath);
	}
}
