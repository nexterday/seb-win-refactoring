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
	/// The result of an Authenticode verification of a file.
	/// </summary>
	public class AuthenticodeResult
	{
		/// <summary>
		/// Indicates whether the signature is catalog-based (as is the case for most Windows system components) instead of embedded.
		/// </summary>
		public bool IsCatalogSigned { get; }

		/// <summary>
		/// Indicates whether the operating system verified the signature of the file successfully.
		/// </summary>
		public bool IsTrusted
		{
			get { return Status == AuthenticodeStatus.Trusted; }
		}

		/// <summary>
		/// The subject of the signer certificate, or <c>default(string)</c> if the file is not trusted or the subject could not be determined.
		/// </summary>
		public string SignerSubject { get; }

		/// <summary>
		/// The thumbprint of the signer certificate, or <c>default(string)</c> if the file is not trusted or the thumbprint could not be determined.
		/// </summary>
		public string SignerThumbprint { get; }

		/// <summary>
		/// The outcome of the verification.
		/// </summary>
		public AuthenticodeStatus Status { get; }

		public AuthenticodeResult(AuthenticodeStatus status, bool isCatalogSigned = false, string signerSubject = default, string signerThumbprint = default)
		{
			IsCatalogSigned = isCatalogSigned;
			SignerSubject = signerSubject;
			SignerThumbprint = signerThumbprint?.ToLowerInvariant();
			Status = status;
		}

		public override string ToString()
		{
			return $"{Status}{(IsCatalogSigned ? " (catalog)" : "")}{(SignerSubject != default ? $", signer: {SignerSubject}" : "")}";
		}
	}
}
