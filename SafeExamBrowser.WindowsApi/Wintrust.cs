/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;
using System.Runtime.InteropServices;

namespace SafeExamBrowser.WindowsApi
{
	/// <summary>
	/// Provides access to the native Windows API exposed by <c>wintrust.dll</c>, used for Authenticode verification (embedded and catalog).
	/// </summary>
	internal static class Wintrust
	{
		internal const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;
		internal const uint TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003;
		internal const uint TRUST_E_NOSIGNATURE = 0x800B0100;
		internal const uint WTD_CHOICE_CATALOG = 2;
		internal const uint WTD_CHOICE_FILE = 1;
		internal const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
		internal const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
		internal const uint WTD_REVOKE_NONE = 0;
		internal const uint WTD_STATEACTION_IGNORE = 0;
		internal const uint WTD_UI_NONE = 2;

		/// <summary>
		/// WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
		/// </summary>
		internal static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

		[DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
		internal static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

		[DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
		internal static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

		[DllImport("wintrust.dll", SetLastError = true)]
		internal static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

		[DllImport("wintrust.dll", SetLastError = true)]
		internal static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

		[DllImport("wintrust.dll", SetLastError = true)]
		internal static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

		[DllImport("wintrust.dll", SetLastError = true)]
		internal static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

		[DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
		internal static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

		[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
		internal struct CATALOG_INFO
		{
			internal uint cbStruct;

			[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
			internal string wszCatalogFile;
		}

		[StructLayout(LayoutKind.Sequential)]
		internal struct WINTRUST_FILE_INFO
		{
			internal uint cbStruct;
			internal IntPtr pcwszFilePath;
			internal IntPtr hFile;
			internal IntPtr pgKnownSubject;
		}

		[StructLayout(LayoutKind.Sequential)]
		internal struct WINTRUST_CATALOG_INFO
		{
			internal uint cbStruct;
			internal uint dwCatalogVersion;
			internal IntPtr pcwszCatalogFilePath;
			internal IntPtr pcwszMemberTag;
			internal IntPtr pcwszMemberFilePath;
			internal IntPtr hMemberFile;
			internal IntPtr pbCalculatedFileHash;
			internal uint cbCalculatedFileHash;
			internal IntPtr pcCatalogContext;
			internal IntPtr hCatAdmin;
		}

		[StructLayout(LayoutKind.Sequential)]
		internal struct WINTRUST_DATA
		{
			internal uint cbStruct;
			internal IntPtr pPolicyCallbackData;
			internal IntPtr pSIPClientData;
			internal uint dwUIChoice;
			internal uint fdwRevocationChecks;
			internal uint dwUnionChoice;
			internal IntPtr pInfoStruct;
			internal uint dwStateAction;
			internal IntPtr hWVTStateData;
			internal IntPtr pwszURLReference;
			internal uint dwProvFlags;
			internal uint dwUIContext;
			internal IntPtr pSignatureSettings;
		}
	}
}
