//
// Copyright (c) 2004-2024 Jaroslaw Kowalski <jaak@jkowalski.net>, Kim Christensen, Julian Verdurmen
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// * Redistributions of source code must retain the above copyright notice,
//   this list of conditions and the following disclaimer.
//
// * Redistributions in binary form must reproduce the above copyright notice,
//   this list of conditions and the following disclaimer in the documentation
//   and/or other materials provided with the distribution.
//
// * Neither the name of Jaroslaw Kowalski nor the names of its
//   contributors may be used to endorse or promote products derived from this
//   software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
// THE POSSIBILITY OF SUCH DAMAGE.
//

namespace NLog.Internal
{
    using System;
    using System.Collections;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;
    using NLog.Layouts;

    /// <summary>
    /// Serializes NLog log events into the OTLP <c>ExportLogsServiceRequest</c> protobuf binary format.
    /// </summary>
    /// <remarks>
    /// Implements manual protobuf encoding without any external proto library dependency.
    /// Writes directly to a <c>MemoryStream</c> in the protobuf wire format with dynamic padding in length-prefix for faster writing.
    /// The output is a complete <c>ExportLogsServiceRequest</c> message as defined in the OpenTelemetry Log Data Model proto schema.
    /// <a href="https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/logs/v1/logs.proto">See OTLP logs.proto</a>
    /// </remarks>
    internal sealed class OtlpProtobufSerializer
    {
        private static readonly long UnixEpochTicks = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;
        private const int MaxStringLength = 64 * 1024;
        public int MaxItemsPerCollection { get; set; } = 1000;
        public int MaxRecursionDepth { get; set; } = 2;

        /// <summary>Gets or sets the layout for capturing the W3C TraceId, SpanId and TraceFlags for each LogRecord.</summary>
        public Layout<System.Diagnostics.ActivityContext?>? ActivityContext { get; set; }

        /// <summary>
        /// Returns an <see cref="OtlpLogRecordBuilder"/> that writes a single OTLP
        /// </summary>
        public OtlpLogRecordBuilder BeginRecord(MemoryStream output)
        {
            return new OtlpLogRecordBuilder(this, output);
        }

        public OtlpBatchBuilder BeginBatch(MemoryStream output)
        {
            return new OtlpBatchBuilder(this, output);
        }


        internal static class AnyValueField
        {
            internal const int StringValue = 1;
            internal const int BoolValue = 2;
            internal const int IntValue = 3;
            internal const int DoubleValue = 4;
            internal const int ArrayValue = 5;
            internal const int KvListValue = 6;
            internal const int BytesValue = 7;
        }

        internal static class  WireType
        {
            internal const int Varint = 0;
            internal const int Fixed64 = 1;
            internal const int LengthDelimited = 2;
            internal const int StartGroup = 3;
            internal const int EndGroup = 4;
            internal const int Fixed32 = 5;
        }

        /// <summary>
        /// Builds a LogRecord protobuf message for a single log event.
        /// </summary>
        internal void BuildLogRecord<T>(MemoryStream stream, LogEventInfo logEvent, string logMessage, IEnumerable<KeyValuePair<T, object?>>? logProperties)
        {
            // LogRecord proto field numbers:
            const int LogRecordTimeUnixNanoField = 1;   // fixed64
            const int LogRecordSeverityNumberField = 2; // Varint (enum SeverityNumber)
            const int LogRecordSeverityTextField = 3;   // string
            const int LogRecordBodyField = 5;           // AnyValue
            const int LogRecordAttributesField = 6;     // repeated KeyValue
            const int LogRecordFlagsField = 8;          // fixed32
            const int LogRecordTraceIdField = 9;        // bytes
            const int LogRecordSpanIdField = 10;        // bytes
            const int LogRecordEventNameField = 12;     // string

            var unixNano = ToUnixNano(logEvent.TimeStamp);
            WriteFixed64Field(stream, LogRecordTimeUnixNanoField, unixNano);

            var severityNumber = MapSeverityNumber(logEvent.Level);
            if (severityNumber != 0)
            {
                WriteVarintField(stream, LogRecordSeverityNumberField, (ulong)severityNumber);
                WriteStringField(stream, LogRecordSeverityTextField, logEvent.Level.ToString());
            }

            if (!string.IsNullOrEmpty(logMessage))
            {
                BuildAnyValueString(stream, LogRecordBodyField, logMessage);
            }

            if (!string.IsNullOrEmpty(logEvent.LoggerName))
            {
                WriteKeyStringValue(stream, LogRecordAttributesField, "logger.name", logEvent.LoggerName);
            }

            if (logEvent.Exception != null)
            {
                WriteKeyStringValue(stream, LogRecordAttributesField, "exception.type", logEvent.Exception.GetType().ToString());
                WriteKeyStringValue(stream, LogRecordAttributesField, "exception.message", logEvent.Exception.Message);
                WriteKeyStringValue(stream, LogRecordAttributesField, "exception.stacktrace", logEvent.Exception.ToString());
            }

            string eventNameKey = string.Empty;
            string eventNameValue = string.Empty;
            if (logProperties != null)
            {
                string eventId = string.Empty;

                if (logEvent.HasProperties)
                {
                    WriteKeyStringValue(stream, LogRecordAttributesField, "log.record.original", logEvent.Message);    // Message Template with placeholders
                    if (logEvent.Properties.TryGetValue("EventId", out var eventIdObj) && eventIdObj != null)
                    {
                        eventId = "EventId";
                        WriteKeyValueScalar(stream, LogRecordAttributesField, "event.id", eventIdObj);
                    }
                    if (logEvent.Properties.TryGetValue("EventName", out var eventNameObj) && eventNameObj is string eventNameString)
                    {
                        eventNameKey = "EventName";
                        eventNameValue = eventNameString;
                    }
                }

                var enumerator = logProperties.GetEnumerator();
                try
                {
                    while (enumerator.MoveNext())
                    {
                        var prop = enumerator.Current;
                        var key = prop.Key?.ToString();
                        if (key is null || string.IsNullOrEmpty(key))
                            continue;

                        if (!ReferenceEquals(eventId, string.Empty) && key == eventId)
                            continue;
                        if (!ReferenceEquals(eventNameKey, string.Empty) && key == eventNameKey)
                            continue;

                        var visitedObjects = new SingleItemOptimizedHashSet<object>();
                        WriteKeyValue(stream, LogRecordAttributesField, key, prop.Value, ref visitedObjects);
                    }
                }
                finally
                {
                    (enumerator as IDisposable)?.Dispose();
                }
            }

            var activityContext = ActivityContext?.RenderValue(logEvent);
            if (activityContext.HasValue)
            {
                var context = activityContext.Value;

                // flags (field 8) only has meaning together with a trace_id
                if (context.TraceId != default && context.TraceFlags != System.Diagnostics.ActivityTraceFlags.None)
                {
                    WriteFixed32Field(stream, LogRecordFlagsField, (uint)context.TraceFlags & 0xFF);
                }

                // trace_id (field 9) and span_id (field 10)
                WriteTraceIdField(stream, LogRecordTraceIdField, context.TraceId);
                WriteSpanIdField(stream, LogRecordSpanIdField, context.SpanId);
            }

            if (!string.IsNullOrEmpty(eventNameValue))
            {
                WriteStringField(stream, LogRecordEventNameField, eventNameValue);
            }
        }

        /// <summary>
        /// Builder for incrementally constructing a single OTLP ResourceLogs entry.
        /// Obtain via <see cref="OtlpProtobufSerializer.BeginRecord"/>; dispose to finalize.
        /// </summary>
        internal struct OtlpLogRecordBuilder : IDisposable
        {
            private readonly OtlpProtobufSerializer _serializer;
            private readonly MemoryStream _stream;
            private readonly SubmessageWriter _resourceLogsWriter;
            private readonly SubmessageWriter _resourceWriter;
            private SubmessageWriter? _scopeLogsWriter;

            internal OtlpLogRecordBuilder(OtlpProtobufSerializer serializer, MemoryStream stream)
            {
                _serializer = serializer;
                _stream = stream;

                // ExportLogsServiceRequest.ResourceLogs
                _resourceLogsWriter = BeginSubmessageField(stream, 1);
                // ResourceLogs.Resource
                _resourceWriter = BeginSubmessageField(stream, 1);
                _scopeLogsWriter = null;
            }

            public void AddResourceAttribute(string key, object value)
            {
                if (_scopeLogsWriter != null)
                    throw new InvalidOperationException("Cannot add Resource attributes after ScopeLogs has started.");
                WriteKeyValueScalar(_stream, 1, key, value);
            }

            public void BeginScope(string scopeName)
            {
                if (_scopeLogsWriter != null)
                    throw new InvalidOperationException("Only one ScopeLogs is supported per builder.");

                _resourceWriter.Dispose();  // Ensure Resource is closed before starting ScopeLogs

                // ScopeLogs { InstrumentationScope scope = 1; repeated LogRecord log_records = 2 }
                _scopeLogsWriter = BeginSubmessageField(_stream, 2);
                if (!string.IsNullOrEmpty(scopeName))
                {
                    // InstrumentationScope { string name = 1; string version = 2 }
                    using (BeginSubmessageField(_stream, 1))
                    {
                        WriteStringField(_stream, 1, scopeName);
                    }
                }
            }

            public void AddLogRecord<T>(LogEventInfo logEvent, string logMessage, IEnumerable<KeyValuePair<T, object?>>? logProperties)
            {
                if (_scopeLogsWriter == null)
                    throw new InvalidOperationException("ScopeLogs must be started before adding LogRecords.");

                using (BeginSubmessageField(_stream, 2))
                {
                    _serializer.BuildLogRecord(_stream, logEvent, logMessage, logProperties);
                }
            }

            public void Complete()
            {
                if (_scopeLogsWriter == null)
                    throw new InvalidOperationException("Completed but without adding ScopeLogs.");

                _scopeLogsWriter?.Dispose();
                _scopeLogsWriter = null;
                _resourceLogsWriter.Dispose();
            }

            public void Dispose() => Complete();
        }

        private static void BuildAnyValueString(MemoryStream stream, int fieldNumber, string value)
        {
            var maxByteCount = Encoding.UTF8.GetMaxByteCount(value.Length);
            BuildAnyValueString(stream, fieldNumber, value, maxByteCount);
        }

        private static void BuildAnyValueString(MemoryStream stream, int fieldNumber, string value, int maxByteCount)
        {
            if (value is null)
                return;

            using (BeginSubmessageField(stream, fieldNumber, maxByteCount))
            {
                WriteStringField(stream, AnyValueField.StringValue, value, maxByteCount);
            }
        }

#if NET8_0_OR_GREATER
        /// <summary>
        /// Formats <paramref name="value"/> into a stack-allocated char buffer via <see cref="ISpanFormattable.TryFormat"/>,
        /// then encodes the result as UTF-8 directly into <paramref name="stream"/> — no intermediate string allocation.
        /// Falls back to a string allocation when the value is too wide for the stack buffer.
        /// Using a generic constraint avoids boxing value-type implementations (e.g. DateTime, DateTimeOffset, Guid).
        /// </summary>
        private static void BuildAnyValueSpanFormattable<T>(MemoryStream stream, int fieldNumber, T value, string? format) where T : ISpanFormattable
        {
            const int StackCharBufferSize = 128;
            Span<char> charBuf = stackalloc char[StackCharBufferSize];
            if (value.TryFormat(charBuf, out int charsWritten, format, System.Globalization.CultureInfo.InvariantCulture))
            {
                var formatted = charBuf.Slice(0, charsWritten);
                var maxByteCount = Encoding.UTF8.GetMaxByteCount(charsWritten);
                using (BeginSubmessageField(stream, fieldNumber, maxByteCount))
                {
                    WriteStringFieldSpan(stream, AnyValueField.StringValue, formatted, maxByteCount);
                }
            }
            else
            {
                BuildAnyValueString(stream, fieldNumber, value.ToString(format, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
            }
        }
#endif

        private static SingleItemOptimizedHashSet<object>.SingleItemScopedInsert StartCollectionScope(ref SingleItemOptimizedHashSet<object> objectsInPath, object value)
        {
            return new SingleItemOptimizedHashSet<object>.SingleItemScopedInsert(value, ref objectsInPath, true);
        }

        internal void BuildAnyValue(MemoryStream stream, int fieldNumber, object? value, ref SingleItemOptimizedHashSet<object> visitedObjects, int recursionDepth = 0)
        {
            if (BuildAnyValueScalar(stream, fieldNumber, value))
                return;

            if (value is IDictionary dict && recursionDepth < MaxRecursionDepth && !visitedObjects.Contains(dict))
            {
                using (StartCollectionScope(ref visitedObjects, dict))
                {
                    using (BeginSubmessageField(stream, fieldNumber))
                    {
                        BuildAnyValueDictionary(stream, dict, ref visitedObjects, recursionDepth + 1);
                    }
                }
                return;
            }

            if (value is IEnumerable<KeyValuePair<string, object>> items && recursionDepth < MaxRecursionDepth && !visitedObjects.Contains(value))
            {
                using (StartCollectionScope(ref visitedObjects, items))
                {
                    using (BeginSubmessageField(stream, fieldNumber))
                    {
                        BuildAnyValueDictionary(stream, items, ref visitedObjects, recursionDepth + 1);
                    }
                }
                return;
            }

            if (value is IList list && recursionDepth < MaxRecursionDepth && !visitedObjects.Contains(value))
            {
                using (StartCollectionScope(ref visitedObjects, list))
                {
                    using (BeginSubmessageField(stream, fieldNumber))
                    {
                        BuildAnyValueArray(stream, list, ref visitedObjects, recursionDepth + 1);
                    }
                }
                return;
            }

            if (value is IEnumerable enumerable && recursionDepth < MaxRecursionDepth && !visitedObjects.Contains(value))
            {
                using (StartCollectionScope(ref visitedObjects, enumerable))
                {
                    using (BeginSubmessageField(stream, fieldNumber))
                    {
                        BuildAnyValueArray(stream, enumerable, ref visitedObjects, recursionDepth + 1);
                    }
                }
                return;
            }

            BuildAnyValueString(stream, fieldNumber, value?.ToString() ?? string.Empty);
        }

        private static bool BuildAnyValueScalar(MemoryStream stream, int fieldNumber, object? value)
        {
            // AnyValue { string string_value = 1; bool bool_value = 2; int64 int_value = 3; double double_value = 4; ArrayValue array_value = 5; KeyValueList kvlist_value = 6 }
            if (value is Enum)
            {
                BuildAnyValueString(stream, fieldNumber, value?.ToString() ?? string.Empty);
                return true;
            }

            if (value is IConvertible convertible)
            {
                switch (convertible.GetTypeCode())
                {
                    case TypeCode.Boolean:
                        // bool_value field: tag(1) + varint(1) = 2 bytes
                        using (BeginSubmessageField(stream, fieldNumber, maxByteCount: 2))
                        {
                            WriteVarintField(stream, AnyValueField.BoolValue, convertible.ToBoolean(System.Globalization.CultureInfo.InvariantCulture) ? 1UL : 0UL);
                        }
                        return true;
                    case TypeCode.SByte:
                    case TypeCode.Int16:
                    case TypeCode.Int32:
                    case TypeCode.Int64:
                        // int_value field: negative values sign-extend to 10 varint bytes: tag(1) + 10 = 11 bytes
                        var varInt = unchecked((ulong)convertible.ToInt64(System.Globalization.CultureInfo.InvariantCulture));
                        using (BeginSubmessageField(stream, fieldNumber, maxByteCount: 11))
                        {
                            WriteVarintField(stream, AnyValueField.IntValue, varInt);
                        }
                        return true;
                    case TypeCode.Byte:
                    case TypeCode.UInt16:
                    case TypeCode.UInt32:
                    case TypeCode.UInt64:
                        // int_value field: max ulong → 10 varint bytes: tag(1) + 10 = 11 bytes
                        var varUInt = convertible.ToUInt64(System.Globalization.CultureInfo.InvariantCulture);
                        using (BeginSubmessageField(stream, fieldNumber, maxByteCount: 11))
                        {
                            WriteVarintField(stream, AnyValueField.IntValue, varUInt);
                        }
                        return true;
                    case TypeCode.Single:
                    case TypeCode.Double:
                    case TypeCode.Decimal:
                        // double_value field: fixed64 → tag(1) + 8 bytes = 9 bytes
                        var doubleVal = convertible.ToDouble(System.Globalization.CultureInfo.InvariantCulture);
                        using (BeginSubmessageField(stream, fieldNumber, maxByteCount: 9))
                        {
                            WriteFixed64Field(stream, AnyValueField.DoubleValue, unchecked((ulong)BitConverter.DoubleToInt64Bits(doubleVal)));
                        }
                        return true;
                    case TypeCode.DateTime:
#if NET8_0_OR_GREATER
                        BuildAnyValueSpanFormattable(stream, fieldNumber, convertible.ToDateTime(System.Globalization.CultureInfo.InvariantCulture), "o");
#else
                        BuildAnyValueString(stream, fieldNumber, convertible.ToDateTime(System.Globalization.CultureInfo.InvariantCulture).ToString("o", System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
#endif
                        return true;
                    default:
                        BuildAnyValueString(stream, fieldNumber, convertible.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
                        return true;
                }
            }

            if (value is DateTimeOffset dateTimeOffset)
            {
#if NET8_0_OR_GREATER
                BuildAnyValueSpanFormattable(stream, fieldNumber, dateTimeOffset, "o");
#else
                BuildAnyValueString(stream, fieldNumber, dateTimeOffset.ToString("o", System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
#endif
                return true;
            }

#if NET8_0_OR_GREATER
            if (value is ISpanFormattable spanFormattable)
            {
                BuildAnyValueSpanFormattable(stream, fieldNumber, spanFormattable, format: null);
                return true;
            }
#endif

            if (value is IFormattable formattable)
            {
                BuildAnyValueString(stream, fieldNumber, formattable.ToString(null, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
                return true;
            }

            if (value is null)
            {
                return true;
            }

            return false;
        }

        private void BuildAnyValueDictionary(MemoryStream stream, IDictionary dict, ref SingleItemOptimizedHashSet<object> visitedObjects, int recursionDepth = 0)
        {
            // AnyValue { KeyValueList kvlist_value = 6 }
            // KeyValueList { repeated KeyValue values = 1 }
            int collectionCount = 0;
            using (BeginSubmessageField(stream, AnyValueField.KvListValue))
            {
                var enumerator = dict.GetEnumerator();
                try
                {
                    while (enumerator.MoveNext())
                    {
                        var key = enumerator.Key?.ToString();
                        if (key is null || string.IsNullOrEmpty(key))
                            continue;

                        if (++collectionCount > MaxItemsPerCollection)
                            break;

                        WriteKeyValue(stream, 1, key, enumerator.Value, ref visitedObjects, recursionDepth);
                    }
                }
                finally
                {
                    (enumerator as IDisposable)?.Dispose();
                }
            }

            if (collectionCount == 0)
            {
                WriteTag(stream, AnyValueField.KvListValue, WireType.LengthDelimited);
                WriteVarint(stream, 0);
            }
        }

        private void BuildAnyValueDictionary(MemoryStream stream, IEnumerable<KeyValuePair<string, object>> items, ref SingleItemOptimizedHashSet<object> visitedObjects, int recursionDepth = 0)
        {
            // AnyValue { KeyValueList kvlist_value = 6 }
            // KeyValueList { repeated KeyValue values = 1 }

            int collectionCount = 0;

            using (BeginSubmessageField(stream, AnyValueField.KvListValue))
            {
                foreach (var item in items)
                {
                    if (string.IsNullOrEmpty(item.Key))
                        continue;

                    if (++collectionCount > MaxItemsPerCollection)
                        break;

                    WriteKeyValue(stream, 1, item.Key, item.Value, ref visitedObjects, recursionDepth);
                }
            }

            if (collectionCount == 0)
            {
                WriteTag(stream, AnyValueField.KvListValue, WireType.LengthDelimited);
                WriteVarint(stream, 0);
            }
        }

        private void BuildAnyValueArray(MemoryStream stream, IList list, ref SingleItemOptimizedHashSet<object> visitedObjects, int recursionDepth = 0)
        {
            // AnyValue { ArrayValue array_value = 5 }
            // ArrayValue { repeated AnyValue values = 1 }
            int listCount = list.Count < MaxItemsPerCollection ? list.Count : MaxItemsPerCollection;
            if (listCount == 0)
            {
                WriteTag(stream, AnyValueField.ArrayValue, WireType.LengthDelimited);
                WriteVarint(stream, 0);
                return;
            }

            using (BeginSubmessageField(stream, AnyValueField.ArrayValue))
            {
                for (int i = 0; i < listCount; i++)
                {
                    BuildAnyValue(stream, 1, list[i], ref visitedObjects, recursionDepth);
                }
            }
        }

        private void BuildAnyValueArray(MemoryStream stream, IEnumerable enumerable, ref SingleItemOptimizedHashSet<object> visitedObjects, int recursionDepth = 0)
        {
            // AnyValue { ArrayValue array_value = 5 }
            // ArrayValue { repeated AnyValue values = 1 }
            int collectionCount = 0;
            using (BeginSubmessageField(stream, AnyValueField.ArrayValue))
            {
                var enumerator = enumerable.GetEnumerator();
                try
                {
                    while (enumerator.MoveNext())
                    {
                        if (++collectionCount > MaxItemsPerCollection)
                            break;

                        BuildAnyValue(stream, 1, enumerator.Current, ref visitedObjects, recursionDepth);
                    }
                }
                finally
                {
                    (enumerator as IDisposable)?.Dispose();
                }
            }

            if (collectionCount == 0)
            {
                WriteTag(stream, AnyValueField.ArrayValue, WireType.LengthDelimited);
                WriteVarint(stream, 0);
            }
        }

        private static void WriteKeyStringValue(MemoryStream parent, int fieldNumber, string key, string value)
        {
            // KeyValue { string key = 1; AnyValue value = 2 }
            var keyMaxBytes = Encoding.UTF8.GetMaxByteCount(key.Length);
            var valueMaxBytes = Encoding.UTF8.GetMaxByteCount(value.Length);
            // +16 accounts for field tags and inner length-prefix bytes of the key string field and AnyValue wrapper
            using (BeginSubmessageField(parent, fieldNumber, keyMaxBytes + valueMaxBytes + 16))
            {
                WriteStringField(parent, 1, key, keyMaxBytes);
                BuildAnyValueString(parent, 2, value, valueMaxBytes);
            }
        }

        internal static void WriteKeyValueScalar(MemoryStream parent, int fieldNumber, string key, object? value)
        {
            if (value is string stringValue)
            {
                WriteKeyStringValue(parent, fieldNumber, key, stringValue);
            }
            else
            {
                // KeyValue { string key = 1; AnyValue value = 2 }
                var keyMaxBytes = Encoding.UTF8.GetMaxByteCount(key.Length);
                // key string field: tag(1)+length(up to 2)+keyMaxBytes; AnyValue wrapper: tag(1)+length(1); largest scalar (int64/uint64): tag(1)+10 varint bytes
                var maxByteCount = value is IConvertible ? keyMaxBytes + 16 : int.MaxValue;
                using (BeginSubmessageField(parent, fieldNumber, maxByteCount))
                {
                    WriteStringField(parent, 1, key, keyMaxBytes);
                    if (!BuildAnyValueScalar(parent, 2, value))
                        BuildAnyValueString(parent, 2, value?.ToString() ?? string.Empty);
                }
            }
        }

        private void WriteKeyValue(MemoryStream parent, int fieldNumber, string key, object? value, ref SingleItemOptimizedHashSet<object> visitedObjects, int recursionDepth = 0)
        {
            if (value is string stringValue)
            {
                WriteKeyStringValue(parent, fieldNumber, key, stringValue);
            }
            else
            {
                // KeyValue { string key = 1; AnyValue value = 2 }
                var keyMaxBytes = Encoding.UTF8.GetMaxByteCount(key.Length);
                // key string field: tag(1)+length(up to 2)+keyMaxBytes; AnyValue wrapper: tag(1)+length(1); largest scalar (int64/uint64): tag(1)+10 varint bytes
                var maxByteCount = value is IConvertible ? keyMaxBytes + 16 : int.MaxValue;
                using (BeginSubmessageField(parent, fieldNumber, maxByteCount))
                {
                    WriteStringField(parent, 1, key, keyMaxBytes);
                    BuildAnyValue(parent, 2, value, ref visitedObjects, recursionDepth);
                }
            }
        }

        private static void WriteVarint(MemoryStream stream, ulong value)
        {
            while (value > 0x7F)
            {
                stream.WriteByte((byte)((value & 0x7F) | 0x80));
                value >>= 7;
            }
            stream.WriteByte((byte)value);
        }

        private static void WriteTag(MemoryStream stream, int fieldNumber, int wireType)
        {
            WriteVarint(stream, (ulong)((fieldNumber << 3) | wireType));
        }

        private static void WriteVarintField(MemoryStream stream, int fieldNumber, ulong value)
        {
            WriteTag(stream, fieldNumber, WireType.Varint);
            WriteVarint(stream, value);
        }

        private static void WriteFixed32Field(MemoryStream stream, int fieldNumber, uint value)
        {
            WriteTag(stream, fieldNumber, WireType.Fixed32);
#if NET || NETSTANDARD2_1_OR_GREATER
            var pos = (int)stream.Position;
            stream.SetLength(pos + 4);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(stream.GetBuffer().AsSpan(pos, 4), value);
            stream.Position = pos + 4;
#else
            for (int i = 0; i < 4; i++)
            {
                stream.WriteByte((byte)(value & 0xFF));
                value >>= 8;
            }
#endif
        }

        private static void WriteFixed64Field(MemoryStream stream, int fieldNumber, ulong value)
        {
            WriteTag(stream, fieldNumber, WireType.Fixed64);
#if NET || NETSTANDARD2_1_OR_GREATER
            var pos = (int)stream.Position;
            stream.SetLength(pos + 8);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(stream.GetBuffer().AsSpan(pos, 8), value);
            stream.Position = pos + 8;
#else
            for (int i = 0; i < 8; i++)
            {
                stream.WriteByte((byte)(value & 0xFF));
                value >>= 8;
            }
#endif
        }

        internal static void WriteStringField(MemoryStream stream, int fieldNumber, string value)
        {
            WriteStringField(stream, fieldNumber, value, Encoding.UTF8.GetMaxByteCount(value.Length));
        }

        private static void WriteStringField(MemoryStream stream, int fieldNumber, string value, int maxByteCount)
        {
#if NET || NETSTANDARD2_1_OR_GREATER
            WriteStringFieldSpan(stream, fieldNumber, value.AsSpan(), maxByteCount);
#else
            if (value.Length > MaxStringLength)
            {
                value = value.Substring(0, MaxStringLength);
                maxByteCount = Encoding.UTF8.GetMaxByteCount(value.Length);
            }

            if (maxByteCount >= SubmessageWriter.MaxContentLength)
                throw new InvalidOperationException($"String field {fieldNumber} is too large ({maxByteCount} bytes exceeds the {SubmessageWriter.MaxContentLength}-byte protobuf limit).");

            var paddedLengthSize = ResolvePaddedContentLength(maxByteCount);
            WriteTag(stream, fieldNumber, WireType.LengthDelimited);
            var varintPos = (int)stream.Position;
            var contentStart = varintPos + paddedLengthSize;
            stream.SetLength(contentStart + maxByteCount);
            var buf = stream.GetBuffer();
            var contentLength = Encoding.UTF8.GetBytes(value, 0, value.Length, buf, contentStart);
            WritePrefixContentLength(contentLength, paddedLengthSize, buf, varintPos);
            stream.SetLength(contentStart + contentLength);
            stream.Position = contentStart + contentLength;
#endif
        }

#if NET || NETSTANDARD2_1_OR_GREATER
        private static void WriteStringFieldSpan(MemoryStream stream, int fieldNumber, ReadOnlySpan<char> value, int maxByteCount)
        {
            if (value.Length > MaxStringLength)
            {
                value = value.Slice(0, MaxStringLength);
                maxByteCount = Encoding.UTF8.GetMaxByteCount(value.Length);
            }

            if (maxByteCount >= SubmessageWriter.MaxContentLength)
                throw new InvalidOperationException($"String field {fieldNumber} is too large ({maxByteCount} bytes exceeds the {SubmessageWriter.MaxContentLength}-byte protobuf limit).");

            var paddedLengthSize = ResolvePaddedContentLength(maxByteCount);
            WriteTag(stream, fieldNumber, WireType.LengthDelimited);
            var varintPos = (int)stream.Position;
            var contentStart = varintPos + paddedLengthSize;
            stream.SetLength(contentStart + maxByteCount);
            var buf = stream.GetBuffer();
            var contentLength = Encoding.UTF8.GetBytes(value, buf.AsSpan(contentStart));
            WritePrefixContentLength(contentLength, paddedLengthSize, buf, varintPos);
            stream.SetLength(contentStart + contentLength);
            stream.Position = contentStart + contentLength;
        }
#endif

        internal static SubmessageWriter BeginSubmessageField(MemoryStream stream, int fieldNumber, int maxByteCount = int.MaxValue)
        {
            return new SubmessageWriter(stream, fieldNumber, maxByteCount);
        }

        internal readonly struct SubmessageWriter : IDisposable
        {
            // Protobuf allows non-minimal (padded) varints — decoders must accept them.
            // fixedLength=false reserves 2 bytes (up to 16,383 bytes content) for small leaf nodes.
            // fixedLength=true  reserves 4 bytes (up to ~256 MB content) for large containers.
            internal const int MaxContentLength = (1 << 28) - 1;
            internal const int MaxContent2ByteLength = (1 << 14) - 1; // 16,383 bytes — the true 2-byte padded varint limit
            internal const int MaxContent2ByteThreshold = MaxContent2ByteLength - 16; // Safety margin for tag + length-prefix overhead of nested fields

            private readonly MemoryStream _stream;
            private readonly ulong _tagValue;
            private readonly int _headerPos;
            private readonly int _tagSize;
            private readonly int _paddedLengthSize;

            internal SubmessageWriter(MemoryStream stream, int fieldNumber, int maxByteCount)
            {
                _tagValue = (ulong)((fieldNumber << 3) | 2);
                _tagSize = _tagValue < 0x80 ? 1 : 2; // field 1-15 = 1 byte tag; field 16+ = 2 bytes
                _stream = stream;
                _headerPos = (int)stream.Position;
                _paddedLengthSize = ResolvePaddedContentLength(maxByteCount);
                stream.Position = _headerPos + _tagSize + _paddedLengthSize;
            }

            public void Dispose()
            {
                var endPos = (int)_stream.Position;
                var contentLength = endPos - _headerPos - _tagSize - _paddedLengthSize;
                if (contentLength <= 0)
                {
                    _stream.Position = _headerPos;
                    _stream.SetLength(_headerPos);
                    return;
                }

                WriteHeader(contentLength);
            }

            private void WriteHeader(int contentLength)
            {
#if NET || NETSTANDARD2_1_OR_GREATER
                var header = _stream.GetBuffer().AsSpan(_headerPos);
                WriteTagToBuffer(header, _tagValue, 0);
                header = header.Slice(_tagSize, _paddedLengthSize);
                const int offset = 0;
#else
                var header = _stream.GetBuffer();
                WriteTagToBuffer(header, _tagValue, _headerPos);
                int offset = _headerPos + _tagSize;
#endif
                WritePrefixContentLength(contentLength, _paddedLengthSize, header, offset);
            }

#if NET || NETSTANDARD2_1_OR_GREATER
            private static void WriteTagToBuffer(Span<byte> buffer, ulong value, int offset)
#else
            private static void WriteTagToBuffer(byte[] buffer, ulong value, int offset)
#endif
            {
                while (value > 0x7F)
                {
                    buffer[offset++] = (byte)((value & 0x7F) | 0x80);
                    value >>= 7;
                }
                buffer[offset] = (byte)value;
            }
        }

        private static void WriteTraceIdField(MemoryStream stream, int fieldNumber, System.Diagnostics.ActivityTraceId traceId)
        {
            if (traceId == default)
                return;

            WriteTag(stream, fieldNumber, WireType.LengthDelimited);
            WriteVarint(stream, 16); // TraceId = 16 bytes

            var pos = (int)stream.Position;
            stream.SetLength(pos + 16);

            traceId.CopyTo(stream.GetBuffer().AsSpan(pos, 16));

            stream.Position = pos + 16;
        }

        private static void WriteSpanIdField(MemoryStream stream, int fieldNumber, System.Diagnostics.ActivitySpanId spanId)
        {
            if (spanId == default)
                return;

            WriteTag(stream, fieldNumber, WireType.LengthDelimited);
            WriteVarint(stream, 8); // SpanId = 8 bytes

            var pos = (int)stream.Position;
            stream.SetLength(pos + 8);

            spanId.CopyTo(stream.GetBuffer().AsSpan(pos, 8));

            stream.Position = pos + 8;
        }

        private static int ResolvePaddedContentLength(int maxByteCount)
        {
            if (maxByteCount > SubmessageWriter.MaxContent2ByteThreshold)
                return 4;
            if (maxByteCount > 127)
                return 2;
            return 1;
        }

#if NET || NETSTANDARD2_1_OR_GREATER
        private static void WritePrefixContentLength(int contentLength, int paddedLengthSize, Span<byte> header, int offset)
#else
        private static void WritePrefixContentLength(int contentLength, int paddedLengthSize, byte[] header, int offset)
#endif
        {
            if (paddedLengthSize == 1)
            {
                if (contentLength > 127)
                    throw new InvalidOperationException($"Protobuf content length {contentLength} exceeds the 1-byte varint limit of 127 bytes.");

                header[offset] = (byte)contentLength;
            }
            else if (paddedLengthSize == 2)
            {
                if (contentLength > SubmessageWriter.MaxContent2ByteLength)
                    throw new InvalidOperationException($"Protobuf content length {contentLength} exceeds the 2-byte padded varint limit of {SubmessageWriter.MaxContent2ByteLength} bytes.");

                // Encode as exactly 2 varint bytes (padded) — valid per the protobuf spec
                header[offset] = (byte)((contentLength & 0x7F) | 0x80);
                header[offset + 1] = (byte)(contentLength >> 7);
            }
            else
            {
                if (contentLength >= SubmessageWriter.MaxContentLength)
                    throw new InvalidOperationException($"Protobuf content length {contentLength} exceeds the 4-byte padded varint limit of {SubmessageWriter.MaxContentLength} bytes.");

                // Encode as exactly 4 varint bytes (padded) — valid per the protobuf spec
                header[offset] = (byte)((contentLength & 0x7F) | 0x80);
                header[offset + 1] = (byte)(((contentLength >> 7) & 0x7F) | 0x80);
                header[offset + 2] = (byte)(((contentLength >> 14) & 0x7F) | 0x80);
                header[offset + 3] = (byte)(contentLength >> 21);
            }
        }

        internal static ulong ToUnixNano(DateTime timestamp)
        {
            var utcTicks = timestamp.ToUniversalTime().Ticks - UnixEpochTicks;
            return utcTicks > 0 ? (ulong)utcTicks * 100UL : 0UL;
        }

        private static int MapSeverityNumber(LogLevel? level)
        {
            if (level == LogLevel.Trace) return 1;   // SEVERITY_NUMBER_TRACE
            if (level == LogLevel.Debug) return 5;   // SEVERITY_NUMBER_DEBUG
            if (level == LogLevel.Info) return 9;    // SEVERITY_NUMBER_INFO
            if (level == LogLevel.Warn) return 13;   // SEVERITY_NUMBER_WARN
            if (level == LogLevel.Error) return 17;  // SEVERITY_NUMBER_ERROR
            if (level == LogLevel.Fatal) return 21;  // SEVERITY_NUMBER_FATAL
            return 0;
        }
    }
}
