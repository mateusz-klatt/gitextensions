using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Diagnostics.Contracts;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Text.RegularExpressions;

namespace GitExtensions.Extensibility.Git;

/// <summary>
/// Models a SHA-1 or SHA-256 Git object ID.
/// </summary>
/// <remarks>
/// <para>Instances are immutable and store the hash bytes in natural (big-endian) order.</para>
/// <para>String forms of this object must be in lower case.</para>
/// </remarks>
public readonly struct ObjectId : IEquatable<ObjectId>, IComparable<ObjectId>, ISpanFormattable
{
    /// <summary>
    /// A set of valid hex characters for validating input strings without allocating.
    /// </summary>
    /// <remarks>
    /// Note that this set contains only lowercase characters, since uppercase hex is not valid for our purposes.
    /// </remarks>
    private static readonly SearchValues<char> _hexChars = SearchValues.Create("0123456789abcdef");

    /// <summary>
    /// Gets the artificial ObjectId used to represent working directory tree (unstaged) changes.
    /// </summary>
    public static ObjectId WorkTreeId { get; } = Parse("1111111111111111111111111111111111111111");

    /// <summary>
    /// Gets the artificial ObjectId used to represent changes staged to the index.
    /// </summary>
    public static ObjectId IndexId { get; } = Parse("2222222222222222222222222222222222222222");

    /// <summary>
    /// Gets the artificial ObjectId used to represent combined diff for merge commits.
    /// </summary>
    public static ObjectId CombinedDiffId { get; } = Parse("3333333333333333333333333333333333333333");

    /// <summary>
    ///  Produces an <see cref="ObjectId"/> populated with random bytes.
    /// </summary>
    [Pure]
    public static ObjectId Random()
    {
        HashBytes data = default;
        System.Random.Shared.NextBytes(((Span<byte>)data).Slice(0, Sha1CharCount / 2));
        return new ObjectId(data, Sha1CharCount);
    }

    /// <summary>
    ///  Gets whether this instance is the default (all-zeroes) value.
    ///  A zero ObjectId interpretation depends on the context:
    ///  - Value not yet set.
    ///  - Empty, should not be added to Git commands.
    ///  - Parsing failed, the input was illegal.
    /// </summary>
    public bool IsZero
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            return Vector256.LoadUnsafe(ref Unsafe.AsRef(in _data[0])) == Vector256<byte>.Zero;
        }
    }

    /// <summary>
    ///  Gets whether this instance represents a commit internal to Git Extensions only,
    ///  used to describe states such as the working directory or index.
    /// </summary>
    public bool IsArtificial
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            if (_isSha256)
            {
                return false;
            }

            ref byte start = ref Unsafe.AsRef(in _data[0]);
            uint last4Bytes = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref start, 16));

            // Artificial IDs are 0x11, 0x22, or 0x33 repeated across all 20 bytes.
            // The last-uint check eliminates real hashes before the SIMD comparison for the first 16 bytes.
            if (last4Bytes is not (0x1111_1111u or 0x2222_2222u or 0x3333_3333u))
            {
                return false;
            }

            Vector128<uint> splat = Vector128.Create(last4Bytes);
            ref uint startAsUint = ref Unsafe.As<byte, uint>(ref start);
            return Vector128.LoadUnsafe(ref startAsUint) == splat;
        }
    }

    /// <summary>
    /// Gets whether this instance does not represent a real git object — either
    /// the default (all-zeroes) value or one of the artificial sentinel values.
    /// </summary>
    public bool IsZeroOrArtificial => IsZero || IsArtificial;

    public const int Sha1CharCount = 40;
    public const int Sha256CharCount = 64;

    [InlineArray(Sha256CharCount / 2)]
    private struct HashBytes
    {
        private byte _element0;
    }

    private readonly HashBytes _data;
    private readonly bool _isSha256;

    private ObjectId(HashBytes data, int charCount)
    {
        _data = data;
        _isSha256 = charCount == Sha256CharCount;
    }

    /// <summary>Returns the length of the full hexadecimal object ID.</summary>
    public int GetCharLength() => _isSha256 ? Sha256CharCount : Sha1CharCount;

    private static bool IsValidLength(int length) => length is Sha1CharCount or Sha256CharCount;

    #region Parsing

    /// <summary>
    /// Parses an <see cref="ObjectId"/> from <paramref name="s"/>.
    /// </summary>
    /// <remarks>
    /// For parsing to succeed, <paramref name="s"/> must be a valid SHA-1 or SHA-256 string.
    /// Any extra characters at the end will cause parsing to fail.
    /// </remarks>
    /// <param name="s">The string to try parsing from.</param>
    /// <returns>The parsed <see cref="ObjectId"/>.</returns>
    /// <exception cref="FormatException"><paramref name="s"/> did not contain a valid SHA-1 or SHA-256 hash.</exception>
    [Obsolete("Only kept to avoid a binary breaking change")]
    [Pure]
    public static ObjectId Parse(string s)
    {
        return Parse(s.AsSpan());
    }

    /// <summary>
    /// Parses an <see cref="ObjectId"/> from <paramref name="s"/>.
    /// </summary>
    /// <remarks>
    /// For parsing to succeed, <paramref name="s"/> must be a valid SHA-1 or SHA-256 span of chars.
    /// Any extra characters at the end will cause parsing to fail.
    /// </remarks>
    /// <param name="s">The span to try parsing from.</param>
    /// <returns>The parsed <see cref="ObjectId"/>.</returns>
    /// <exception cref="FormatException"><paramref name="s"/> did not contain a valid SHA-1 or SHA-256 hash.</exception>
    [Pure]
    [OverloadResolutionPriority(1)]
    public static ObjectId Parse(ReadOnlySpan<char> s)
    {
        if (!TryParse(s, out ObjectId id))
        {
            throw new FormatException($"Unable to parse object ID \"{s}\".");
        }

        return id;
    }

    /// <summary>
    /// Parses an <see cref="ObjectId"/> from a regex <see cref="Capture"/> that was produced by matching against <paramref name="s"/>.
    /// </summary>
    /// <remarks>
    /// <para>This method avoids the temporary string created by calling <see cref="Capture.Value"/>.</para>
    /// <para>For parsing to succeed, <paramref name="s"/> must be a valid SHA-1 or SHA-256 string.</para>
    /// </remarks>
    /// <param name="s">The string that the regex <see cref="Capture"/> was produced from.</param>
    /// <param name="capture">The regex capture/group that describes the location of the SHA-1 hash within <paramref name="s"/>.</param>
    /// <returns>The parsed <see cref="ObjectId"/>.</returns>
    /// <exception cref="FormatException"><paramref name="s"/> did not contain a valid SHA-1 or SHA-256 hash.</exception>
    [Pure]
    public static ObjectId Parse(string s, Capture capture)
    {
        if (s is null || capture is null || !TryParse(s.AsSpan(capture.Index, capture.Length), out ObjectId id))
        {
            throw new FormatException($"Unable to parse object ID \"{s}\".");
        }

        return id;
    }

    /// <summary>
    /// Attempts to parse an <see cref="ObjectId"/> from <paramref name="s"/>.
    /// </summary>
    /// <remarks>
    /// For parsing to succeed, <paramref name="s"/> must be a valid SHA-1 or SHA-256 string.
    /// Any extra characters at the end will cause parsing to fail, unlike for
    /// overload <see cref="TryParse(string,int,out ObjectId)"/>.
    /// </remarks>
    /// <param name="s">The string to try parsing from.</param>
    /// <param name="objectId">The parsed <see cref="ObjectId"/>, or <see langword="default"/> if parsing was unsuccessful.</param>
    /// <returns><c>true</c> if parsing was successful, otherwise <c>false</c>.</returns>
    public static bool TryParse(string? s, out ObjectId objectId)
    {
        if (s is null)
        {
            objectId = default;
            return false;
        }

        return TryParse(s.AsSpan(), out objectId);
    }

    /// <summary>
    /// Attempts to parse an <see cref="ObjectId"/> from <paramref name="s"/>, starting at <paramref name="offset"/>.
    /// </summary>
    /// <remarks>
    /// For parsing to succeed, <paramref name="s"/> must contain a valid SHA-1 or SHA-256 starting at <paramref name="offset"/>.
    /// Any extra characters before or after this substring will be ignored, unlike for
    /// overload <see cref="TryParse(string,out ObjectId)"/>.
    /// </remarks>
    /// <param name="s">The string to try parsing from.</param>
    /// <param name="offset">The position within <paramref name="s"/> to start parsing from.</param>
    /// <param name="objectId">The parsed <see cref="ObjectId"/>, or <see langword="default"/> if parsing was unsuccessful.</param>
    /// <returns><c>true</c> if parsing was successful, otherwise <c>false</c>.</returns>
    public static bool TryParse(string? s, int offset, out ObjectId objectId)
    {
        if (s is null || (uint)offset > (uint)s.Length || s.Length - offset < Sha1CharCount)
        {
            objectId = default;
            return false;
        }

        return (s.Length - offset >= Sha256CharCount && TryParse(s.AsSpan(offset, Sha256CharCount), out objectId))
            || TryParse(s.AsSpan(offset, Sha1CharCount), out objectId);
    }

    /// <summary>
    /// Parses an <see cref="ObjectId"/> from a span of hex chars.
    /// </summary>
    /// <remarks>
    /// <para>For parsing to succeed, <paramref name="hex"/> must contain exactly 40 or 64 hex characters.</para>
    /// </remarks>
    /// <param name="hex">The char span to parse.</param>
    /// <param name="objectId">The parsed <see cref="ObjectId"/>.</param>
    /// <returns><c>true</c> if parsing succeeded, otherwise <c>false</c>.</returns>
    [Pure]
    public static bool TryParse(in ReadOnlySpan<char> hex, out ObjectId objectId)
    {
        if (!IsValidLength(hex.Length))
        {
            objectId = default;
            return false;
        }

        HashBytes data = default;
        if (Convert.FromHexString(hex, data, out _, out int bytesWritten) != OperationStatus.Done || bytesWritten != hex.Length / 2)
        {
            objectId = default;
            return false;
        }

        objectId = new ObjectId(data, hex.Length);
        return true;
    }

    /// <summary>
    /// Parses an <see cref="ObjectId"/> from a span of ASCII hex bytes.
    /// </summary>
    /// <remarks>
    /// <para>For parsing to succeed, <paramref name="hex"/> must contain exactly 40 or 64 ASCII hex bytes.</para>
    /// </remarks>
    /// <param name="hex">The byte span to parse.</param>
    /// <param name="objectId">The parsed <see cref="ObjectId"/>.</param>
    /// <returns><c>true</c> if parsing succeeded, otherwise <c>false</c>.</returns>
    [Pure]
    public static bool TryParse(in ReadOnlySpan<byte> hex, out ObjectId objectId)
    {
        if (!IsValidLength(hex.Length))
        {
            objectId = default;
            return false;
        }

        HashBytes data = default;
        if (Convert.FromHexString(hex, data, out _, out int bytesWritten) != OperationStatus.Done || bytesWritten != hex.Length / 2)
        {
            objectId = default;
            return false;
        }

        objectId = new ObjectId(data, hex.Length);
        return true;
    }

    #endregion

    /// <summary>
    /// Identifies whether <paramref name="s"/> contains a valid SHA-1 or SHA-256 hash.
    /// </summary>
    /// <remarks>
    /// Valid hash strings may only contain lowercase hex characters, and must be 40 or 64 characters long.
    /// </remarks>
    /// <param name="s">The string to validate.</param>
    /// <returns><c>true</c> if <paramref name="s"/> is a valid SHA-1 hash, otherwise <c>false</c>.</returns>
    [Pure]
    public static bool IsValid(string s) => IsValidLength(s.Length) && IsValidCharacters(s);

    /// <summary>
    /// Identifies whether <paramref name="s"/> contains between <paramref name="minLength"/> and 64 valid hex characters.
    /// </summary>
    /// <param name="s">The string to validate.</param>
    /// <returns><c>true</c> if <paramref name="s"/> is a valid partial SHA-1 hash, otherwise <c>false</c>.</returns>
    [Pure]
    public static bool IsValidPartial(string s, int minLength) => s.Length >= minLength && s.Length <= Sha256CharCount && IsValidCharacters(s);

    private static bool IsValidCharacters(string s) => !s.AsSpan().ContainsAnyExcept(_hexChars);

    #region IComparable<ObjectId>

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int CompareTo(ObjectId other)
    {
        return ((ReadOnlySpan<byte>)_data).Slice(0, GetCharLength() / 2)
            .SequenceCompareTo(((ReadOnlySpan<byte>)other._data).Slice(0, other.GetCharLength() / 2));
    }

    #endregion

    /// <summary>
    /// Returns the full hexadecimal object ID.
    /// </summary>
    public override string ToString()
    {
        return ToShortString(GetCharLength());
    }

    /// <summary>
    /// Returns the first <paramref name="length"/> characters of the object ID.
    /// </summary>
    /// <param name="length">The length of the returned string. Defaults to <c>8</c>.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is less than one or exceeds the object ID length.</exception>
    [Pure]
    [SuppressMessage("Style", "IDE0057:Use range operator", Justification = "Performance")]
    public string ToShortString(int length = 8)
    {
        if (length < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, "Cannot be less than one.");
        }

        if (length > GetCharLength())
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, $"Cannot be greater than {GetCharLength()}.");
        }

        // Even lengths: write hex directly into the string buffer — single allocation, no Substring.
        if ((length & 1) == 0)
        {
            return string.Create(length, this, static (chars, self) =>
            {
                int neededBytes = chars.Length / 2;
                ReadOnlySpan<byte> src = ((ReadOnlySpan<byte>)self._data).Slice(0, neededBytes);
                Convert.TryToHexStringLower(src, chars, out _);
            });
        }

        // Odd lengths: decode one extra byte then trim.
        int neededBytesCount = (length + 1) / 2;
        ReadOnlySpan<byte> bytes = ((ReadOnlySpan<byte>)_data).Slice(0, neededBytesCount);
        return Convert.ToHexStringLower(bytes).Substring(0, length);
    }

    /// <summary>
    /// Writes the full lowercase hexadecimal object ID directly into <paramref name="destination"/>
    /// without allocating a string. Ideal for building git command arguments.
    /// </summary>
    /// <param name="destination">A span large enough to hold the full object ID.</param>
    /// <returns><see langword="true"/> if the write succeeded, <see langword="false"/> if the destination is too small.</returns>
    [Pure]
    public bool WriteTo(Span<char> destination)
    {
        if (destination.Length < GetCharLength())
        {
            return false;
        }

        return Convert.TryToHexStringLower(((ReadOnlySpan<byte>)_data).Slice(0, GetCharLength() / 2), destination, out _);
    }

    #region ISpanFormattable

    string IFormattable.ToString(string? format, IFormatProvider? formatProvider) => ToString();

    bool ISpanFormattable.TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format, IFormatProvider? provider)
    {
        if (destination.Length < GetCharLength())
        {
            charsWritten = 0;
            return false;
        }

        bool result = Convert.TryToHexStringLower(((ReadOnlySpan<byte>)_data).Slice(0, GetCharLength() / 2), destination, out charsWritten);
        return result;
    }

    #endregion

    #region Equality and hashing

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Equals(ObjectId other)
    {
        return _isSha256 == other._isSha256 && ((ReadOnlySpan<byte>)_data).SequenceEqual(other._data);
    }

    public override bool Equals(object? obj) => obj is ObjectId id && Equals(id);

    public override int GetHashCode()
    {
        return Unsafe.ReadUnaligned<int>(ref Unsafe.AsRef(in _data[0]));
    }

    public static bool operator ==(ObjectId left, ObjectId right) => left.Equals(right);
    public static bool operator !=(ObjectId left, ObjectId right) => !left.Equals(right);

    #endregion
}
