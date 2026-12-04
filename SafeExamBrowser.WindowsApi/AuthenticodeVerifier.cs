/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SafeExamBrowser.Logging.Contracts;
using SafeExamBrowser.WindowsApi.Contracts;

namespace SafeExamBrowser.WindowsApi
{
	/// <summary>
	/// Verifies Authenticode signatures via <c>WinVerifyTrust</c>. Embedded signatures as well as catalog signatures (as used by most Windows
	/// system components, e.g. <c>CredentialUIBroker.exe</c>) are supported. The file is held open with write sharing denied for the duration of
	/// the verification, and verification results are only cached for a short time and only for an unchanged file (size and write time).
	/// </summary>
	/// <remarks>
	/// In contrast to <see cref="X509Certificate.CreateFromSignedFile(string)"/>, which merely extracts the certificate embedded in a file
	/// without verifying that it actually belongs to the file, this class validates the signature against the file contents. This prevents
	/// spoofing by renaming executables, patching their version information or copying a signature blob into another file.
	/// </remarks>
	public class AuthenticodeVerifier : IAuthenticodeVerifier
	{
		private static readonly TimeSpan CACHE_LIFETIME = TimeSpan.FromSeconds(60);
		private const int CACHE_LIMIT = 256;

		private readonly ConcurrentDictionary<string, CacheEntry> cache;
		private readonly ILogger logger;

		public AuthenticodeVerifier(ILogger logger)
		{
			this.cache = new ConcurrentDictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);
			this.logger = logger;
		}

		public AuthenticodeResult Verify(string filePath)
		{
			try
			{
				if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
				{
					return new AuthenticodeResult(AuthenticodeStatus.FileUnavailable);
				}

				var file = new FileInfo(filePath);

				if (cache.TryGetValue(file.FullName, out var entry) && entry.IsValidFor(file))
				{
					return entry.Result;
				}

				var result = VerifyUncached(file.FullName);

				if (cache.Count >= CACHE_LIMIT)
				{
					cache.Clear();
				}

				cache[file.FullName] = new CacheEntry(file, result);

				return result;
			}
			catch (Exception e)
			{
				logger.Error($"Failed to verify Authenticode signature of '{filePath}'!", e);

				return new AuthenticodeResult(AuthenticodeStatus.Error);
			}
		}

		private AuthenticodeResult VerifyUncached(string path)
		{
			try
			{
				using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
				{
					var handle = stream.SafeFileHandle.DangerousGetHandle();
					var embedded = VerifyEmbedded(path, handle);

					if (embedded == 0)
					{
						var (subject, thumbprint) = ReadSigner(path);

						return new AuthenticodeResult(AuthenticodeStatus.Trusted, false, subject, thumbprint);
					}

					var catalog = VerifyCatalog(path, handle, out var catalogPath);

					if (catalog)
					{
						var (subject, thumbprint) = ReadSigner(catalogPath);

						return new AuthenticodeResult(AuthenticodeStatus.Trusted, true, subject, thumbprint);
					}

					var unsigned = embedded == Wintrust.TRUST_E_NOSIGNATURE
						|| embedded == Wintrust.TRUST_E_SUBJECT_FORM_UNKNOWN
						|| embedded == Wintrust.TRUST_E_PROVIDER_UNKNOWN;

					logger.Debug($"Authenticode verification of '{path}' failed with code 0x{embedded:X8} and no matching trusted catalog.");

					return new AuthenticodeResult(unsigned ? AuthenticodeStatus.NotSigned : AuthenticodeStatus.Invalid);
				}
			}
			catch (IOException e)
			{
				logger.Warn($"Could not open '{path}' for Authenticode verification: {e.Message}");

				return new AuthenticodeResult(AuthenticodeStatus.FileUnavailable);
			}
			catch (UnauthorizedAccessException e)
			{
				logger.Warn($"Access to '{path}' denied for Authenticode verification: {e.Message}");

				return new AuthenticodeResult(AuthenticodeStatus.FileUnavailable);
			}
		}

		private uint VerifyEmbedded(string path, IntPtr fileHandle)
		{
			var pathPointer = Marshal.StringToHGlobalUni(path);
			var infoPointer = IntPtr.Zero;

			try
			{
				var info = new Wintrust.WINTRUST_FILE_INFO
				{
					cbStruct = (uint) Marshal.SizeOf(typeof(Wintrust.WINTRUST_FILE_INFO)),
					pcwszFilePath = pathPointer,
					hFile = fileHandle
				};

				infoPointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Wintrust.WINTRUST_FILE_INFO)));
				Marshal.StructureToPtr(info, infoPointer, false);

				return Invoke(infoPointer, Wintrust.WTD_CHOICE_FILE);
			}
			finally
			{
				if (infoPointer != IntPtr.Zero)
				{
					Marshal.FreeHGlobal(infoPointer);
				}

				Marshal.FreeHGlobal(pathPointer);
			}
		}

		private bool VerifyCatalog(string path, IntPtr fileHandle, out string catalogPath)
		{
			catalogPath = default;

			foreach (var algorithm in new[] { "SHA256", "SHA1" })
			{
				var admin = IntPtr.Zero;

				try
				{
					if (!Wintrust.CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0))
					{
						continue;
					}

					var size = 0u;

					Wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, fileHandle, ref size, null, 0);

					if (size == 0)
					{
						continue;
					}

					var hash = new byte[size];

					if (!Wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, fileHandle, ref size, hash, 0))
					{
						continue;
					}

					var previous = IntPtr.Zero;
					var current = Wintrust.CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref previous);

					while (current != IntPtr.Zero)
					{
						var info = new Wintrust.CATALOG_INFO { cbStruct = (uint) Marshal.SizeOf(typeof(Wintrust.CATALOG_INFO)) };

						if (Wintrust.CryptCATCatalogInfoFromContext(current, ref info, 0) && VerifyCatalogMember(path, fileHandle, admin, info.wszCatalogFile, hash))
						{
							catalogPath = info.wszCatalogFile;
							Wintrust.CryptCATAdminReleaseCatalogContext(admin, current, 0);

							return true;
						}

						previous = current;
						current = Wintrust.CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref previous);
					}
				}
				catch (EntryPointNotFoundException)
				{
					logger.Warn("Catalog verification is not supported on this operating system version!");

					return false;
				}
				finally
				{
					if (admin != IntPtr.Zero)
					{
						Wintrust.CryptCATAdminReleaseContext(admin, 0);
					}
				}
			}

			return false;
		}

		private bool VerifyCatalogMember(string path, IntPtr fileHandle, IntPtr admin, string catalogFile, byte[] hash)
		{
			var catalogPointer = Marshal.StringToHGlobalUni(catalogFile);
			var hashPointer = Marshal.AllocHGlobal(hash.Length);
			var infoPointer = IntPtr.Zero;
			var pathPointer = Marshal.StringToHGlobalUni(path);
			var tagPointer = Marshal.StringToHGlobalUni(ToHex(hash));

			try
			{
				Marshal.Copy(hash, 0, hashPointer, hash.Length);

				var info = new Wintrust.WINTRUST_CATALOG_INFO
				{
					cbStruct = (uint) Marshal.SizeOf(typeof(Wintrust.WINTRUST_CATALOG_INFO)),
					pcwszCatalogFilePath = catalogPointer,
					pcwszMemberTag = tagPointer,
					pcwszMemberFilePath = pathPointer,
					hMemberFile = fileHandle,
					pbCalculatedFileHash = hashPointer,
					cbCalculatedFileHash = (uint) hash.Length,
					hCatAdmin = admin
				};

				infoPointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Wintrust.WINTRUST_CATALOG_INFO)));
				Marshal.StructureToPtr(info, infoPointer, false);

				return Invoke(infoPointer, Wintrust.WTD_CHOICE_CATALOG) == 0;
			}
			finally
			{
				if (infoPointer != IntPtr.Zero)
				{
					Marshal.FreeHGlobal(infoPointer);
				}

				Marshal.FreeHGlobal(catalogPointer);
				Marshal.FreeHGlobal(hashPointer);
				Marshal.FreeHGlobal(pathPointer);
				Marshal.FreeHGlobal(tagPointer);
			}
		}

		private uint Invoke(IntPtr infoPointer, uint unionChoice)
		{
			var data = new Wintrust.WINTRUST_DATA
			{
				cbStruct = (uint) Marshal.SizeOf(typeof(Wintrust.WINTRUST_DATA)),
				dwProvFlags = Wintrust.WTD_REVOCATION_CHECK_NONE | Wintrust.WTD_CACHE_ONLY_URL_RETRIEVAL,
				dwStateAction = Wintrust.WTD_STATEACTION_IGNORE,
				dwUIChoice = Wintrust.WTD_UI_NONE,
				dwUnionChoice = unionChoice,
				fdwRevocationChecks = Wintrust.WTD_REVOKE_NONE,
				pInfoStruct = infoPointer
			};
			var dataPointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Wintrust.WINTRUST_DATA)));
			var action = Wintrust.GenericVerifyV2;
			var noWindow = new IntPtr(-1);

			try
			{
				Marshal.StructureToPtr(data, dataPointer, false);

				return Wintrust.WinVerifyTrust(noWindow, ref action, dataPointer);
			}
			finally
			{
				Marshal.FreeHGlobal(dataPointer);
			}
		}

		/// <summary>
		/// Reads the signer from an already verified signed file (executable or catalog). Must only be called after a successful verification.
		/// </summary>
		private (string subject, string thumbprint) ReadSigner(string signedFile)
		{
			try
			{
				using (var certificate = X509Certificate.CreateFromSignedFile(signedFile))
				{
					return (certificate.Subject, certificate.GetCertHashString());
				}
			}
			catch (Exception e)
			{
				logger.Debug($"Could not read signer of '{signedFile}': {e.Message}");

				return (default, default);
			}
		}

		private static string ToHex(byte[] data)
		{
			var builder = new StringBuilder(data.Length * 2);

			foreach (var value in data)
			{
				builder.Append(value.ToString("X2"));
			}

			return builder.ToString();
		}

		private class CacheEntry
		{
			private readonly DateTime created;
			private readonly long length;
			private readonly DateTime lastWrite;

			internal AuthenticodeResult Result { get; }

			internal CacheEntry(FileInfo file, AuthenticodeResult result)
			{
				created = DateTime.UtcNow;
				length = file.Length;
				lastWrite = file.LastWriteTimeUtc;
				Result = result;
			}

			internal bool IsValidFor(FileInfo file)
			{
				return DateTime.UtcNow - created < CACHE_LIFETIME && file.Length == length && file.LastWriteTimeUtc == lastWrite;
			}
		}
	}
}
