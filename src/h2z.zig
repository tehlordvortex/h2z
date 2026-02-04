const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Uri = std.Uri;
const net = Io.net;
const http = std.http;
const heap = std.heap;
const assert = std.debug.assert;

const gen = @import("gen.zig");
const util = @import("util.zig");
const TailAllocation = util.TailAllocation;
pub const Pipe = util.Pipe;

const builtin = @import("builtin");
const native_endian: std.builtin.Endian = .native;

const log_scope = .h2z;
const log = std.log.scoped(log_scope);

pub const disable_tls = std.options.http_disable_tls;
pub const network_endian: std.builtin.Endian = .big;
pub const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const ErrorCode = enum(u32) {
    /// Often used to indicate a clean shutdown.
    NO_ERROR = 0x0,
    /// Generic error, suitable for use when none of the other errors fit.
    PROTOCOL_ERROR = 0x1,
    INTERNAL_ERROR = 0x2,
    /// Endpoint sent an invalid WINDOW_UPDATE or otherwise violated the flow-control
    /// protocol.
    FLOW_CONTROL_ERROR = 0x3,
    SETTINGS_TIMEOUT = 0x4,
    /// Endpoint received a frame after a stream was half-closed.
    STREAM_CLOSED = 0x5,
    FRAME_SIZE_ERROR = 0x6,
    /// Endpoint refused the stream without processing it.
    REFUSED_STREAM = 0x7,
    /// Stream is no longer needed.
    CANCEL = 0x8,
    COMPRESSION_ERROR = 0x9,
    /// Connection established due to a CONNECT request was abnormnally closed.
    CONNECT_ERROR = 0xa,
    /// Endpoint thinks you might be doing too much.
    ENHANCE_YOUR_CALM = 0xb,
    /// Underlying transport has properties that do not meet minimum security
    /// requirements.
    INADEQUATE_SECURITY = 0xc,
    HTTP_1_1_REQUIRED = 0xd,
    _,
};

pub const Frame = union(Type) {
    DATA: Data,
    HEADERS: Headers,
    PRIORITY: Priority,
    RST_STREAM: ResetStream,
    SETTINGS: Settings,
    PING: Ping,
    GOAWAY: GoAway,
    WINDOW_UPDATE: WindowUpdate,
    CONTINUATION: Continuation,

    pub const Length = u24;

    pub const Type = enum(u8) {
        DATA = 0x0,
        HEADERS = 0x1,
        PRIORITY = 0x2,
        RST_STREAM = 0x3,
        SETTINGS = 0x4,
        // PUSH_PROMISE = 0x5, // unsupported
        PING = 0x6,
        GOAWAY = 0x7,
        WINDOW_UPDATE = 0x8,
        CONTINUATION = 0x9,
        _,
    };

    const Raw = struct {
        // packed structs considered harmful, beware:
        // https://ziggit.dev/t/wrong-sizes-of-extern-packed-structs/6053/11
        // https://ziggit.dev/t/whats-the-equivalent-of-c-struct-attribute-packed/9364/7
        // packed structs may include padding if the backing integer doesn't fit into one
        // of the standard integer types

        pub const Header = extern struct {
            meta: packed struct(u32) {
                type: Type,
                /// The length of the frame, excluding the size of the header (9 octets).
                len: Length,
            } align(1),
            /// The semantics of a particular flag are dependent on the type of frame.
            flags: u8 align(1) = 0,
            stream_id: StreamId align(1),

            comptime {
                assert(@sizeOf(@This()) == 9);
            }
        };

        pub const Priority = extern struct {
            stream_dependency: StreamId align(1),
            weight: u8 align(1),

            comptime {
                assert(@sizeOf(@This()) == 5);
            }
        };

        pub const Setting = extern struct {
            id: Id align(1),
            value: Value align(1),

            comptime {
                assert(@sizeOf(@This()) == 6);
            }

            pub const Id = enum(u16) {
                HEADER_TABLE_SIZE = 0x1,
                ENABLE_PUSH = 0x2,
                MAX_CONCURRENT_STREAMS = 0x3,
                INITIAL_WINDOW_SIZE = 0x4,
                MAX_FRAME_SIZE = 0x5,
                MAX_HEADER_LIST_SIZE = 0x6,
                NO_RFC7540_PRIORITIES = 0x9,
                _,
            };

            pub const Value = u32;
        };

        pub const GoAway = extern struct {
            last_stream_id: StreamId align(1),
            error_code: ErrorCode align(1),

            comptime {
                assert(@sizeOf(@This()) == 8);
            }
        };

        pub const WindowUpdate = packed struct(u32) {
            increment: u31,
            /// Reserved
            _: u1 = 0,
        };
    };

    pub const Data = struct {
        stream_id: StreamId,
        flags: Flags,
        payload: []const u8,
        padding: ?u8 = null,

        pub const Flags = packed struct(u8) {
            END_STREAM: bool = false,
            /// Currently has no semantic meaning
            _: u2 = 0,
            PADDED: bool = false,
            /// Currently has no semantic meaning
            _2: u4 = 0,
        };

        pub fn write(self: *const Data, w: *Io.Writer) !void {
            var len: Length = @intCast(self.payload.len);
            if (self.padding != null) {
                assert(self.flags.PADDED);
                len += 1;
            }

            const header: Raw.Header = .{
                .meta = .{
                    .type = .DATA,
                    .len = len,
                },
                .flags = @bitCast(self.flags),
                .stream_id = self.stream_id,
            };
            try w.writeStruct(header, network_endian);
            if (self.padding) |padding|
                try w.writeByte(padding);
            try w.writeAll(self.payload);
            if (self.padding) |padding| {
                const padding_bytes: [255]u8 = @splat(0);
                try w.writeAll(padding_bytes[0..padding]);
            }
        }
    };

    pub const Headers = struct {
        stream_id: StreamId,
        flags: Flags,
        payload: []const u8,
        padding: ?u8 = null,

        pub const Flags = packed struct(u8) {
            END_STREAM: bool = false,
            /// Currently has no semantic meaning
            _: u1 = 0,
            END_HEADERS: bool = false,
            PADDED: bool = false,
            /// Currently has no semantic meaning
            _2: u1 = 0,
            PRIORITY: bool = false,
            /// Currently has no semantic meaning
            _3: u2 = 0,
        };

        pub fn write(self: *const Headers, w: *Io.Writer) !void {
            var len: Length = @intCast(self.payload.len);
            if (self.padding != null) {
                assert(self.flags.PADDED);
                len += 1;
            }

            const header: Raw.Header = .{
                .meta = .{
                    .type = .HEADERS,
                    .len = len,
                },
                .flags = @bitCast(self.flags),
                .stream_id = self.stream_id,
            };
            try w.writeStruct(header, network_endian);
            if (self.padding) |padding|
                try w.writeByte(padding);
            try w.writeAll(self.payload);
            if (self.padding) |padding| {
                const padding_bytes: [255]u8 = @splat(0);
                try w.writeAll(padding_bytes[0..padding]);
            }
        }
    };

    pub const Continuation = struct {
        stream_id: StreamId,
        flags: Flags,
        payload: []const u8,

        pub const Flags = packed struct(u8) {
            /// Currently has no semantic meaning
            _: u2 = 0,
            END_HEADERS: bool = false,
            /// Currently has no semantic meaning
            _2: u5 = 0,
        };

        pub fn write(self: *const Continuation, w: *Io.Writer) !void {
            const len: Length = @intCast(self.payload.len);
            const header: Raw.Header = .{
                .meta = .{
                    .type = .HEADERS,
                    .len = len,
                },
                .flags = @bitCast(self.flags),
                .stream_id = self.stream_id,
            };
            try w.writeStruct(header, network_endian);
            try w.writeAll(self.payload);
        }
    };

    pub const Priority = struct {
        stream_id: StreamId,
        exclusive: bool,
        stream_dependency: StreamId,
        weight: u8,
    };

    pub const ResetStream = struct {
        stream_id: StreamId,
        error_code: ErrorCode,

        pub fn write(self: *const ResetStream, w: *Io.Writer) !void {
            const header: Raw.Header = .{
                .stream_id = self.stream_id,
                .meta = .{
                    .type = .RST_STREAM,
                    .len = @sizeOf(ErrorCode),
                },
            };
            try w.writeStruct(header, network_endian);
            try w.writeInt(u32, @intFromEnum(self.error_code), network_endian);
        }
    };

    pub const Settings = struct {
        flags: Flags,
        payload: []const Raw.Setting,

        pub const Flags = packed struct(u8) {
            ACK: bool = false,
            /// Currently has no semantic meaning
            _: u7 = 0,
        };

        pub fn format(self: *const Settings, w: *Io.Writer) !void {
            try w.writeAll(".{ ");

            var idx: usize = 0;
            for (self.payload) |item| {
                try w.writeAll(".");

                if (std.enums.tagName(Raw.Setting.Id, item.id)) |tag_name|
                    try w.writeAll(tag_name)
                else
                    try w.print("0x{x}", .{item.id});

                try w.print("={}", .{item.value});

                if (idx < self.payload.len - 1)
                    try w.writeAll(", ");
                idx += 1;
            }

            try w.writeAll(" }");
        }

        pub fn write(self: *const Settings, w: *Io.Writer) !void {
            const header: Raw.Header = .{
                .stream_id = .zero,
                .flags = @bitCast(self.flags),
                .meta = .{
                    .type = .SETTINGS,
                    // safety: items can only ever have at most maxInt(u16) items
                    .len = @intCast(self.payload.len * @sizeOf(Raw.Setting)),
                },
            };
            try w.writeStruct(header, network_endian);

            for (self.payload) |item| {
                try w.writeStruct(item, network_endian);
            }
        }
    };

    pub const Ping = struct {
        flags: Flags,
        payload: u64,

        pub const Flags = packed struct(u8) {
            ACK: bool,
            /// Currently has no semantic meaning
            _: u7 = 0,
        };

        pub fn write(self: *const Ping, w: *Io.Writer) !void {
            const header: Raw.Header = .{
                .stream_id = .zero,
                .flags = @bitCast(self.flags),
                .meta = .{
                    .type = .PING,
                    .len = @sizeOf(u64),
                },
            };
            try w.writeStruct(header, network_endian);
            try w.writeInt(u64, self.payload, network_endian);
        }
    };

    pub const GoAway = struct {
        payload: []const u8,
        error_code: ErrorCode,
        last_stream_id: StreamId,

        pub fn write(self: *const GoAway, w: *Io.Writer) !void {
            const len: Length = @intCast(self.payload.len);
            const header: Raw.Header = .{
                .meta = .{
                    .type = .GOAWAY,
                    .len = @sizeOf(Raw.GoAway) + len,
                },
                .stream_id = .zero,
            };
            const raw_frame: Raw.GoAway = .{
                .error_code = self.error_code,
                .last_stream_id = self.last_stream_id,
            };
            try w.writeStruct(header, network_endian);
            try w.writeStruct(raw_frame, network_endian);
            try w.writeAll(self.payload);
        }
    };

    pub const WindowUpdate = struct {
        stream_id: StreamId,
        increment: u31,

        pub const min_increment = 1;
        pub const max_increment = std.math.maxInt(u31);

        pub fn write(self: *const WindowUpdate, w: *Io.Writer) !void {
            const header: Raw.Header = .{
                .meta = .{
                    .type = .WINDOW_UPDATE,
                    .len = @sizeOf(Raw.WindowUpdate),
                },
                .stream_id = self.stream_id,
            };
            const raw_frame: Raw.WindowUpdate = .{ .increment = self.increment };
            try w.writeStruct(header, network_endian);
            try w.writeStruct(raw_frame, network_endian);
        }
    };

    pub const ReadError = Io.Reader.Error || error{ Protocol, Size };

    /// `buffer` must live as long as Frame is used if it holds a payload.
    /// It must also be large enough to hold the payload of the frame,
    /// otherwise, this will return error.Size.
    pub fn read(r: *Io.Reader, buffer: []u8) ReadError!?Frame {
        var header = try r.takeStruct(Frame.Raw.Header, network_endian);
        return switch (header.meta.type) {
            .DATA => {
                if (header.stream_id.eql(StreamId.zero)) {
                    log.debug("received DATA frame on control stream", .{});
                    return error.Protocol;
                }

                var len = header.meta.len;
                var frame: Data = .{
                    .stream_id = header.stream_id,
                    .flags = @bitCast(header.flags),
                    .payload = undefined,
                };

                if (frame.flags.PADDED) {
                    const padding = try r.takeByte();
                    frame.padding = padding;
                    if (len < 1 + padding) return error.Size;
                    len -= 1 + padding;
                }

                if (buffer.len < len) return error.Size;
                frame.payload = buffer[0..len];
                try r.readSliceAll(buffer[0..len]);
                if (frame.padding) |padding|
                    try r.discardAll(padding);

                return .{ .DATA = frame };
            },
            .HEADERS => {
                if (header.stream_id.eql(StreamId.zero)) {
                    log.debug("received HEADERS frame on control stream", .{});
                    return error.Protocol;
                }

                var len = header.meta.len;
                var frame: Headers = .{
                    .stream_id = header.stream_id,
                    .flags = @bitCast(header.flags),
                    .payload = undefined,
                };

                if (frame.flags.PADDED) {
                    const padding = try r.takeByte();
                    frame.padding = padding;
                    if (len < 1 + padding) return error.Size;
                    len -= 1 + padding;
                }

                if (frame.flags.PRIORITY) {
                    if (len < @sizeOf(Raw.Priority)) return error.Size;
                    try r.discardAll(@sizeOf(Raw.Priority));
                    len -= @sizeOf(Raw.Priority);
                }

                if (buffer.len < len) return error.Size;
                frame.payload = buffer[0..len];
                try r.readSliceAll(buffer[0..len]);
                if (frame.padding) |padding|
                    try r.discardAll(padding);

                return .{ .HEADERS = frame };
            },
            .RST_STREAM => {
                if (header.stream_id.eql(StreamId.zero)) {
                    log.debug("received RST_STREAM frame on control stream", .{});
                    return error.Protocol;
                }

                if (header.meta.len != 4) {
                    log.debug("received RST_STREAM frame with an invalid length len={}", .{header.meta.len});
                    return error.Size;
                }

                const error_code = r.takeEnum(ErrorCode, network_endian) catch |err| switch (err) {
                    error.InvalidEnumTag => unreachable, // ErrorCode is a non-exhaustive enum
                    error.ReadFailed => return error.ReadFailed,
                    error.EndOfStream => return error.EndOfStream,
                };
                const frame: ResetStream = .{
                    .stream_id = header.stream_id,
                    .error_code = error_code,
                };
                return .{ .RST_STREAM = frame };
            },
            .SETTINGS => {
                if (!header.stream_id.eql(StreamId.zero)) {
                    log.debug("received SETTINGS frame on non-control stream id={}", .{header.stream_id});
                    return error.Protocol;
                }

                if (buffer.len < header.meta.len) return error.Size;
                if (header.meta.len % @sizeOf(Raw.Setting) != 0) {
                    log.debug("received SETTINGS frame with an invalid length len={}", .{header.meta.len});
                    return error.Size;
                }

                const count = header.meta.len / @sizeOf(Raw.Setting);
                const items_base: [*]Raw.Setting = @ptrCast(@alignCast(buffer.ptr));
                const items = items_base[0..count];

                for (items) |*item| {
                    item.* = try r.takeStruct(Raw.Setting, network_endian);
                }

                const frame: Settings = .{
                    .flags = @bitCast(header.flags),
                    .payload = items,
                };
                return .{ .SETTINGS = frame };
            },
            .PING => {
                if (!header.stream_id.eql(StreamId.zero)) {
                    log.debug("received PING frame on non-control stream id={}", .{header.stream_id});
                    return error.Protocol;
                }

                if (header.meta.len != @sizeOf(u64)) return error.Size;
                const data = try r.takeInt(u64, network_endian);
                const frame: Ping = .{
                    .payload = data,
                    .flags = @bitCast(header.flags),
                };
                return .{ .PING = frame };
            },
            .GOAWAY => {
                if (!header.stream_id.eql(StreamId.zero)) {
                    log.debug("received GOAWAY frame on non-control stream stream_id={}", .{header.stream_id});
                    return error.Protocol;
                }

                if (header.meta.len < @sizeOf(Raw.GoAway)) return error.Size;
                const len = header.meta.len - @sizeOf(Raw.GoAway);
                if (buffer.len < len) return error.Size;

                var raw_frame = try r.takeStruct(Raw.GoAway, network_endian);
                try r.readSliceAll(buffer[0..len]);
                const frame: GoAway = .{
                    .payload = buffer[0..len],
                    .error_code = raw_frame.error_code,
                    .last_stream_id = raw_frame.last_stream_id,
                };
                return .{ .GOAWAY = frame };
            },
            .WINDOW_UPDATE => {
                if (header.meta.len != @sizeOf(Raw.WindowUpdate)) return error.Size;

                var raw_frame = try r.takeStruct(Raw.WindowUpdate, network_endian);
                const frame: WindowUpdate = .{
                    .stream_id = header.stream_id,
                    .increment = raw_frame.increment,
                };
                return .{ .WINDOW_UPDATE = frame };
            },
            .CONTINUATION => {
                if (header.stream_id.eql(StreamId.zero)) {
                    log.debug("received CONTINUATION frame on control stream", .{});
                    return error.Protocol;
                }

                if (buffer.len < header.meta.len) return error.Size;
                try r.readSliceAll(buffer[0..header.meta.len]);

                const frame: Continuation = .{
                    .stream_id = header.stream_id,
                    .flags = @bitCast(header.flags),
                    .payload = buffer[0..header.meta.len],
                };
                return .{ .CONTINUATION = frame };
            },
            .PRIORITY => {
                if (header.stream_id.eql(StreamId.zero)) {
                    log.debug("received PRIORITY frame on control stream", .{});
                    return error.Protocol;
                }

                if (header.meta.len != @sizeOf(Raw.Priority)) return error.Size;
                const raw_frame = try r.takeStruct(Raw.Priority, network_endian);
                const frame: Priority = .{
                    .stream_id = header.stream_id,
                    .exclusive = raw_frame.stream_dependency.flag == 1,
                    .stream_dependency = raw_frame.stream_dependency,
                    .weight = raw_frame.weight,
                };
                return .{ .PRIORITY = frame };
            },
            else => { // unsupported frame type
                var remaining: usize = header.meta.len;
                while (remaining > 0) {
                    remaining -= try r.discard(.limited(remaining));
                }

                return null;
            },
        };
    }

    pub fn write(self: Frame, w: *Io.Writer) !void {
        return switch (self) {
            .DATA => |d| d.write(w),
            .HEADERS => |h| h.write(w),
            .RST_STREAM => |rs| rs.write(w),
            .SETTINGS => |s| s.write(w),
            .PING => |p| p.write(w),
            .GOAWAY => |g| g.write(w),
            .CONTINUATION => |c| c.write(w),
            .WINDOW_UPDATE => |wu| wu.write(w),
            .PRIORITY => unreachable, // unsupported
        };
    }
};

pub const HPACK = struct {
    /// Implements a dynamic table as described in RFC7541.
    /// Indexes are 1-based, with values in the table starting *after*
    /// the values in the static table, i.e. indexes 1-static_len refer
    /// to the static table;
    pub const Table = struct {
        /// Externally managed, holds entries and their metadata.
        /// When resizing the buffer, `setMaxCapacity` must be called first
        /// with the new size, to evict items as needed.
        /// buffer[0..end] must then be copied into the new buffer.
        buffer: []u8,
        /// Number of bytes that may be used in `buffer`. This may be changed
        /// with a call to `resize`, and can at most be `max_capacity`.
        capacity: u32,
        /// Maximum number of bytes that may be used in `buffer`. This must be
        /// updated using `setMaxCapacity`, which will evict items as needed if
        /// the new value is smaller.
        max_capacity: u32,

        /// Number of items in buffer
        len: u32 = 0,
        /// Valid data ends here in buffer
        end: u32 = 0,

        /// Holds the predefined static table items as laid out in
        /// Appendix A of RFC7541
        /// https://httpwg.org/specs/rfc7541.html#rfc.section.A
        pub const static_entries = gen.hpack_static_table_entries;

        pub const Entry = struct {
            name: []const u8,
            value: []const u8,

            /// Entry must have been created with `arena`
            pub fn deinit(self: *Entry, arena: Allocator) void {
                arena.free(self.value);
                arena.free(self.name);
                self.* = undefined;
            }

            /// Caller owns allocated memory.
            pub fn dupe(entry: Entry, arena: Allocator) !Entry {
                const name = try arena.dupe(u8, entry.name);
                errdefer arena.free(name);
                const value = try arena.dupe(u8, entry.value);
                return .{ .name = name, .value = value };
            }

            pub fn eql(entry: Entry, other: Entry) bool {
                return std.mem.eql(u8, entry.name, other.name) and std.mem.eql(u8, entry.value, other.value);
            }

            fn meta(entry: Entry) Meta {
                return .{
                    .name_len = @intCast(entry.name.len),
                    .value_len = @intCast(entry.value.len),
                };
            }

            const Meta = extern struct {
                name_len: u32 align(8),
                value_len: u32 align(8),

                comptime {
                    assert(@sizeOf(Meta) == 16);
                }

                fn size(self: Meta) u32 {
                    return self.name_len + self.value_len + 32;
                }

                /// buffer must contain at the very least the leading
                /// metadata, and the full entry data
                fn entry(self: Meta, buffer: []const u8) Entry {
                    var entry_offset: usize = @sizeOf(Entry.Meta);
                    const name = buffer[entry_offset..][0..self.name_len];
                    entry_offset += self.name_len;
                    const value = buffer[entry_offset..][0..self.value_len];
                    return .{
                        .name = name,
                        .value = value,
                    };
                }
            };
        };

        pub fn init(buffer: []u8) Table {
            return .{
                .buffer = buffer,
                .capacity = @intCast(buffer.len),
                .max_capacity = @intCast(buffer.len),
            };
        }

        /// Invalidates all pointers to strings within the table.
        /// Empties the table if entry's size is larger than max_size, otherwise
        /// entries are evicted from the end to make space.
        /// Asserts that the entry is not in the static table.
        pub fn add(self: *Table, entry: Entry) void {
            assert(for (static_entries) |static_entry| {
                if (static_entry.eql(entry)) break false;
            } else true);

            const entry_size = entry.meta().size();
            if (entry_size > self.capacity) {
                self.clear();
                return;
            }

            while ((self.capacity - self.end) < entry_size) self.evict();
            @memmove(self.buffer[entry_size..][0..self.end], self.buffer[0..self.end]);
            self.end += entry_size;
            self.len += 1;

            const entry_buffer = self.buffer[0..entry_size];
            copyInto(entry_buffer, entry);
        }

        fn copyInto(entry_buffer: []u8, entry: Entry) void {
            const meta = entry.meta();
            var offset: usize = @sizeOf(Entry.Meta);
            @memcpy(entry_buffer[0..offset], std.mem.asBytes(&meta));
            @memcpy(entry_buffer[offset..][0..entry.name.len], entry.name);
            offset += entry.name.len;
            @memcpy(entry_buffer[offset..][0..entry.value.len], entry.value);
            offset += entry.value.len;
            @memcpy(entry_buffer[offset..], std.mem.asBytes(&meta));
        }

        pub const ResizeError = error{Resize};
        pub fn resize(self: *Table, new_capacity: u32) ResizeError!void {
            if (new_capacity > self.max_capacity) return error.Resize;

            self.capacity = new_capacity;
            while (self.end > self.capacity) self.evict();
        }

        pub fn setMaxCapacity(self: *Table, new_max_capacity: u32) void {
            self.max_capacity = new_max_capacity;
            if (self.capacity > self.max_capacity)
                self.resize(self.max_capacity) catch |err| switch (err) {
                    error.Resize => unreachable,
                };
        }

        /// Invalidates all pointers to strings within the table.
        pub fn clear(self: *Table) void {
            self.end = 0;
            self.len = 0;
        }

        /// Iterates over entries in the static table, and then
        /// the dynamic table.
        /// The dynamic table must not be modified during iteration.
        pub const Iterator = struct {
            table: *const Table,
            index: ?u32 = 1,
            offset: u32 = 0,

            pub fn init(table: *const Table) Iterator {
                return .{ .table = table };
            }

            pub fn next(self: *Iterator) ?Entry {
                const index = self.index orelse return null;
                defer {
                    const next_index = index + 1;
                    if (next_index > self.table.totalLen()) {
                        assert(self.offset == self.table.end);
                        self.index = null;
                    } else self.index = next_index;
                }

                if (index <= static_entries.len) return static_entries[index - 1];

                const meta = self.table.metaAt(.leading, self.offset);
                const size = meta.size();
                const entry_buffer = self.table.buffer[self.offset..][0..size];

                self.offset += size;
                return meta.entry(entry_buffer);
            }
        };

        pub fn iterator(self: *const Table) Iterator {
            return .init(self);
        }

        pub const GetError = error{OutOfRange};
        /// Slices in the returned Entry are invalidated by any modifications
        /// to the table.
        pub fn get(self: *const Table, index: u32) GetError!Entry {
            assert(index >= 1);

            if (index > self.totalLen()) return error.OutOfRange;

            var it = self.iterator();
            var idx: u32 = 1;
            while (idx < index) {
                _ = it.next().?;
                idx += 1;
            }

            return it.next().?;
        }

        pub const GetIndexResult = struct {
            index: u32,
            /// Invalidated by any modifications to the table.
            entry: Entry,
        };

        /// Returns the index of the corresponding entry in the table, if any.
        /// If value is non-null, the returned Entry will always match both name and value.
        pub fn getIndex(self: *const Table, name: []const u8, value: ?[]const u8) ?GetIndexResult {
            var it = self.iterator();
            var idx: u32 = 0;
            while (it.next()) |entry| {
                idx += 1;
                if (std.mem.eql(u8, entry.name, name)) {
                    if (value) |val|
                        if (!std.mem.eql(u8, entry.value, val)) continue;

                    return .{
                        .index = idx,
                        .entry = entry,
                    };
                }
            }
            return null;
        }

        /// Returns the length of the table, including the static entries
        pub fn totalLen(self: *const Table) u32 {
            return self.len + @as(u32, @intCast(static_entries.len));
        }

        inline fn evict(self: *Table) void {
            if (self.end == 0) return;
            assert(self.end >= @sizeOf(Entry.Meta) * 2);

            const tail = self.metaAt(.trailing, self.end);
            self.end -= tail.size();
            self.len -= 1;
        }

        const MetaPosition = enum { leading, trailing };
        inline fn metaAt(self: *const Table, position: MetaPosition, offset: usize) Entry.Meta {
            const tail_offset = switch (position) {
                .leading => offset,
                .trailing => offset - @sizeOf(Entry.Meta),
            };
            const tail_bytes = self.buffer[tail_offset..][0..@sizeOf(Entry.Meta)];
            return std.mem.bytesToValue(Entry.Meta, tail_bytes);
        }
    };

    const FieldRepr = packed struct(u4) {
        never_index: u1 = 0,
        dts_update: u1 = 0,
        literal: u1 = 0,
        indexed: u1 = 0,

        const Kind = enum {
            /// https://httpwg.org/specs/rfc7541.html#indexed.header.representation
            indexed,
            /// https://httpwg.org/specs/rfc7541.html#literal.header.representation
            literal,
            /// https://httpwg.org/specs/rfc7541.html#literal.header.without.indexing
            literal_unindexed,
            /// https://httpwg.org/specs/rfc7541.html#literal.header.never.indexed
            literal_never_indexed,
            /// https://httpwg.org/specs/rfc7541.html#encoding.context.update
            dynamic_table_size_update,

            fn peek(r: *Io.Reader) !Kind {
                const byte = try r.peekByte();
                const nibble: u4 = @intCast(byte >> 4);
                const fr: FieldRepr = @bitCast(nibble);
                return fr.kind();
            }

            fn repr(self: Kind) FieldRepr {
                return switch (self) {
                    .indexed => .{ .indexed = 1 },
                    .literal => .{ .literal = 1 },
                    .dynamic_table_size_update => .{ .dts_update = 1 },
                    .literal_never_indexed => .{ .never_index = 1 },
                    .literal_unindexed => .{},
                };
            }

            fn prefixLen(self: Kind) u4 {
                return switch (self) {
                    .indexed => 7,
                    .literal => 6,
                    .dynamic_table_size_update => 5,
                    .literal_never_indexed => 4,
                    .literal_unindexed => 4,
                };
            }
        };

        fn kind(self: FieldRepr) Kind {
            if (self.indexed == 1) return .indexed;
            if (self.literal == 1) return .literal;
            if (self.dts_update == 1) return .dynamic_table_size_update;
            if (self.never_index == 1) return .literal_never_indexed;
            return .literal_unindexed;
        }
    };

    // https://httpwg.org/specs/rfc7541.html#integer.representation
    const IntChunk = packed struct(u8) {
        value: u7,
        continuation_flag: bool = true,
    };

    // https://httpwg.org/specs/rfc7541.html#string.literal.representation
    const StrFlags = packed struct(u8) {
        _: u7 = 0,
        huffman_encoded: bool,
    };

    pub const Decoder = struct {
        pub const DecodePrimitiveError = Io.Reader.Error || Io.Writer.Error || error{Overflow};

        /// Decodes a prefix_len-bit prefixed integer from `r`.
        /// If the integer doesn't fit into `T`, returns error.Overflow.
        /// In practice, most HTTP/2 numbers are expected to fit within a u32.
        pub fn decodeInt(comptime T: type, r: *Io.Reader, prefix_len: u4) DecodePrimitiveError!T {
            assert(prefix_len >= 1);
            assert(@typeInfo(T) == .int or @typeInfo(T) == .comptime_int);

            // The maximum value for this is 255, with a prefix_len of 8
            const max_prefix_value: u8 = @intCast((@as(u9, 1) << prefix_len) - 1);

            var byte = try r.takeByte();
            var decoded: T = byte & max_prefix_value;
            if (decoded < max_prefix_value) return decoded;

            var done = false;
            var shl_offset: std.math.Log2Int(T) = 0;
            while (!done) {
                byte = try r.takeByte();
                var chunk: IntChunk = @bitCast(byte);
                decoded = try std.math.add(T, decoded, @as(T, chunk.value) << shl_offset);
                shl_offset += 7;
                done = !chunk.continuation_flag;
            }

            return decoded;
        }

        pub const DecodeStrError = DecodePrimitiveError || Huffman.DecodeError;

        /// Decodes a string that may or may not be huffman encoded
        /// If the string's length is larger than `Len`, returns error.Overflow.
        pub fn decodeStr(comptime Len: type, r: *Io.Reader, w: *Io.Writer) DecodeStrError!void {
            const flags: StrFlags = @bitCast(try r.peekByte());
            const len = try decodeInt(Len, r, 7);

            if (flags.huffman_encoded)
                try Huffman.decode(r, w, .limited(len))
            else
                try r.streamExact(w, len);
        }

        pub const DecodeFieldError = Allocator.Error || DecodePrimitiveError || DecodeStrError || Huffman.DecodeError || Table.ResizeError || Table.GetError;
        pub fn decodeField(table: *Table, r: *Io.Reader, gpa: Allocator) DecodeFieldError!Table.Entry {
            const kind = try FieldRepr.Kind.peek(r);
            switch (kind) {
                .dynamic_table_size_update => {
                    const new_size = try decodeInt(u32, r, kind.prefixLen());
                    try table.resize(new_size);
                    return decodeField(table, r, gpa);
                },
                .indexed => {
                    const index = try decodeInt(u32, r, kind.prefixLen());
                    const entry = try table.get(index);
                    return entry.dupe(gpa);
                },
                .literal, .literal_unindexed, .literal_never_indexed => {
                    const index = try decodeInt(u32, r, kind.prefixLen());
                    if (index == 0) {
                        var aw: Io.Writer.Allocating = .init(gpa);
                        errdefer aw.deinit();

                        try decodeStr(u32, r, &aw.writer);
                        const name = try aw.toOwnedSlice();

                        try decodeStr(u32, r, &aw.writer);
                        const value = try aw.toOwnedSlice();

                        const entry: Table.Entry = .{
                            .name = name,
                            .value = value,
                        };
                        defer if (kind == .literal) table.add(entry);
                        return entry;
                    }

                    const table_entry = try table.get(index);

                    const name = try gpa.dupe(u8, table_entry.name);
                    errdefer gpa.free(name);

                    var aw: Io.Writer.Allocating = .init(gpa);
                    errdefer aw.deinit();

                    try decodeStr(u32, r, &aw.writer);
                    const value = try aw.toOwnedSlice();

                    const entry: Table.Entry = .{
                        .name = name,
                        .value = value,
                    };
                    defer if (kind == .literal) table.add(entry);
                    return entry;
                },
            }
        }
    };

    pub const Encoder = struct {
        pub fn encodeInt(comptime T: type, w: *Io.Writer, prefix_len: u4, repr_bits: u4, value: T) !void {
            assert(prefix_len >= 1);
            assert(@typeInfo(T) == .int or @typeInfo(T) == .comptime_int);

            // The maximum value for this is 255, with a prefix_len of 8
            const max_prefix_value: u8 = @intCast((@as(u9, 1) << prefix_len) - 1);
            const repr_prefix = @as(u8, repr_bits) << 4;
            if (value < max_prefix_value) {
                const byte: u8 = @intCast(value);
                return try w.writeInt(u8, repr_prefix | byte, network_endian);
            }

            try w.writeInt(u8, repr_prefix | max_prefix_value, network_endian);
            var remainder: T = value - max_prefix_value;

            while (remainder >= 128) {
                const chunk: IntChunk = .{ .value = @truncate(remainder) };
                try w.writeInt(u8, @bitCast(chunk), network_endian);

                remainder >>= 7;
            }

            try w.writeInt(u8, @intCast(remainder), network_endian);
        }

        pub const StrOptions = struct {
            huffman_encoded: bool = false,
        };
        pub fn encodeStr(w: *Io.Writer, bytes: []const u8, options: StrOptions) !void {
            const flags: StrFlags = .{ .huffman_encoded = options.huffman_encoded };
            const flags_byte: u8 = @bitCast(flags);
            const repr_bits: u4 = @intCast(flags_byte >> 4);
            try encodeInt(usize, w, 7, repr_bits, bytes.len);
            try w.writeAll(bytes);
        }

        pub const FieldOptions = struct {
            index_mode: Index = .auto,
            huffman_mode: HuffmanMode = .auto,

            const Index = enum { auto, none, never };
            const HuffmanMode = enum { auto, never };
        };

        pub fn encodeField(table: *Table, gpa: Allocator, w: *Io.Writer, entry: Table.Entry, options: FieldOptions) !void {
            var kind: FieldRepr.Kind = switch (options.index_mode) {
                .auto => .literal,
                .none => .literal_unindexed,
                .never => .literal_never_indexed,
            };
            const use_huffman = switch (options.huffman_mode) {
                .auto => true, // TODO: heuristics?
                .never => false,
            };

            var aw: Io.Writer.Allocating = .init(gpa);
            defer aw.deinit();

            const existing_index = table.getIndex(entry.name, entry.value) orelse table.getIndex(entry.name, null);

            if (existing_index) |result| {
                const index = result.index;
                // If the value & name pair exist in either table, and we're not
                // in one of the no index modes, use it directly
                if (std.mem.eql(u8, result.entry.value, entry.value) and options.index_mode == .auto) {
                    kind = .indexed;
                    const repr_bits: u4 = @bitCast(kind.repr());
                    try encodeInt(u32, w, kind.prefixLen(), repr_bits, index);
                    return;
                }

                const repr_bits: u4 = @bitCast(kind.repr());
                try encodeInt(u32, w, kind.prefixLen(), repr_bits, index);

                // otherwise, we also encode the value of the entry, adding it
                // to the dynamic table if needed.
                if (use_huffman)
                    try encodeHuffman(w, &aw, entry.value)
                else
                    try encodeStr(w, entry.value, .{});

                if (kind == .literal) table.add(entry);
                return;
            }

            const repr_bits: u4 = @bitCast(kind.repr());
            try encodeInt(u32, w, kind.prefixLen(), repr_bits, 0);

            // if not, we need to encode both the name and value
            if (use_huffman) {
                try encodeHuffman(w, &aw, entry.name);
                aw.clearRetainingCapacity();
                try encodeHuffman(w, &aw, entry.value);
            } else {
                try encodeStr(w, entry.name, .{});
                try encodeStr(w, entry.value, .{});
            }

            if (kind == .literal) table.add(entry);
        }

        fn encodeHuffman(w: *Io.Writer, aw: *Io.Writer.Allocating, buffer: []const u8) !void {
            var r: Io.Reader = .fixed(buffer);
            try Huffman.encode(&r, &aw.writer, .unlimited);
            try encodeStr(w, aw.written(), .{ .huffman_encoded = true });
        }
    };
};

/// Implements Huffman encoding and decoding using the static codes
/// as described in RFC7541
pub const Huffman = struct {
    pub const Entry = gen.HuffmanEntry;

    pub const entries = gen.huffman_entries;
    pub const table = gen.huffman_table;

    const vector_len = std.simd.suggestVectorLength(u8) orelse 16; // TODO: dreams of simd
    const IntBuffer = @Int(.unsigned, vector_len * 8);

    pub const EncodeError = error{ ReadFailed, WriteFailed };
    pub fn encode(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) EncodeError!void {
        var buffer: IntBuffer = 0;
        var num_bits: std.math.Log2IntCeil(@TypeOf(buffer)) = 0;
        var remaining = limit;

        while (remaining.nonzero()) {
            const byte = r.takeByte() catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.ReadFailed,
            };
            const entry = entries[byte];

            buffer = (buffer << entry.bits) | entry.code;
            num_bits += entry.bits;

            while (num_bits >= 8) {
                num_bits -= 8;
                try w.writeByte(@truncate(buffer >> @intCast(num_bits)));
                buffer &= (@as(@TypeOf(buffer), 1) << @intCast(num_bits)) - 1;
            }
            remaining = remaining.subtract(1).?;
        }

        if (num_bits > 0) {
            const padding: std.math.Log2Int(u8) = @intCast(8 - num_bits);
            const pad_bits = (@as(u8, 1) << padding) - 1;
            const byte: u8 = @intCast(buffer);
            try w.writeByte((byte << padding) | pad_bits);
        }
    }

    pub const DecodeError = error{ ReadFailed, WriteFailed, HuffmanCode };
    pub fn decode(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) DecodeError!void {
        var code: u32 = 0;
        var buffer: IntBuffer = 0;
        var num_bits: std.math.Log2IntCeil(@TypeOf(buffer)) = 0;
        var num_code_bits: std.math.Log2Int(@TypeOf(code)) = 0;
        var remaining = limit;

        while (remaining.nonzero()) {
            const bytes_read = r.peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.ReadFailed,
            };

            const limited = remaining.slice(bytes_read);
            for (limited) |byte| {
                buffer = (buffer << 8) | byte;
                num_bits += 8;
                r.toss(1);
                if (num_bits == @typeInfo(@TypeOf(buffer)).int.bits) break;
            }

            bit_loop: while (num_bits > 0 and num_code_bits <= 30) {
                num_bits -= 1;
                const next_bit: u1 = @truncate(buffer >> @intCast(num_bits));
                code = (code << 1) | next_bit;
                num_code_bits += 1;

                if (table.get(@enumFromInt(num_code_bits))) |bit_entries| {
                    for (bit_entries) |entry| {
                        if (entry.code == code) {
                            switch (entry.symbol) {
                                // A Huffman-encoded string literal containing the
                                // EOS symbol MUST be treated as a decoding error.
                                .eos => return error.HuffmanCode,
                                .byte => |b| try w.writeByte(b),
                            }

                            code = 0;
                            num_code_bits = 0;
                            continue :bit_loop;
                        }
                    }
                }
            }

            if (num_code_bits > 30) return error.HuffmanCode;
            remaining = remaining.subtract(limited.len).?;
        }

        if (num_code_bits > 0) {
            // A padding strictly longer than 7 bits MUST be treated as a decoding error.
            if (num_code_bits > 7) return error.HuffmanCode;

            const eos = entries[entries.len - 1];
            const shift = eos.bits - num_code_bits;
            const masked = eos.code >> shift & ((@as(@TypeOf(code), 1) << num_code_bits) - 1);

            // A padding not corresponding to the most significant bits of the
            // code for the EOS symbol MUST be treated as a decoding error.
            if (code != masked) return error.HuffmanCode;
        }
    }
};

/// To avoid collisions, clients and servers assign ascending stream identifiers
/// that MUST be odd and even respectively.
/// Client connections that start as part of an HTTP/1.1 Upgrade request
/// must use identifiers > 1, since the response for the initial request
/// is sent on stream 1.
pub const StreamId = packed struct(u32) {
    inner: u31,
    /// Mostly reserved, but used as, e.g. the exclusive bit in PRIORITY frames
    flag: u1 = 0,

    /// "0" is a special stream for control operations on the connection itself.
    pub const zero: StreamId = .fromInt(0);
    pub const max: StreamId = .fromInt(std.math.maxInt(u31));

    pub const Type = enum { client, server };

    pub inline fn eql(id: StreamId, other: StreamId) bool {
        return id.inner == other.inner;
    }

    pub inline fn order(id: StreamId, other: StreamId) std.math.Order {
        return std.math.order(id.inner, other.inner);
    }

    pub inline fn fromInt(int: u31) StreamId {
        return .{ .inner = int };
    }

    /// Returns the next ID after the given ID or null
    /// if it would overflow.
    /// Asserts `current` is an ID of the given type.
    pub inline fn next(current: StreamId, id_type: Type) ?StreamId {
        var inner = current.inner;
        switch (id_type) {
            .client => {
                assert(inner == 0 or inner % 2 == 1);
                if (inner == 0) return .fromInt(1);
            },
            .server => {
                assert(inner == 0 or inner % 2 == 0);
                if (inner == 0) return .fromInt(2);
            },
        }

        inner = std.math.add(u31, inner, 2) catch |err| switch (err) {
            error.Overflow => return null,
        };
        return .fromInt(inner);
    }
};

pub const Client = struct {
    io: Io,
    allocator: Allocator,
    mutex: Io.Mutex = .init,
    connections: std.DoublyLinkedList = .{},
    read_buffer_size: usize = Connection.Settings.std_default.max_frame_size,
    write_buffer_size: usize = Connection.Settings.std_default.max_frame_size,

    pub const Connection = struct {
        io: Io,
        allocator: Allocator,
        reader: net.Stream.Reader,
        writer: net.Stream.Writer,
        port: u16,
        host_len: u8,
        encode_table: HPACK.Table = undefined,
        decode_table: HPACK.Table = undefined,
        decode_buffer: std.ArrayList(u8) = .empty,
        state: State = .open,
        closed_event: Io.Event = .unset,
        /// How much data is the peer allowed to send to us?
        recv_window: i32 = Settings.std_default.initial_window_size,
        /// How much data are we allowed to send to the peer?
        send_window: i32 = Settings.std_default.initial_window_size,
        write_mutex: Io.Mutex = .init,
        write_cond: Io.Condition = .init,
        next_stream_id: ?StreamId = .fromInt(1),
        last_processed_stream_id: StreamId = .zero,
        error_code: ErrorCode = .NO_ERROR,
        settings: Settings = .std_default,
        pending_settings: ?Settings = null,
        peer_settings: Settings = .std_default,
        streams: std.DoublyLinkedList = .{},
        stream_pool: heap.MemoryPool(Stream) = .empty,
        reader_future: ?Io.Future(ReadWorkerError!void) = null,
        client_node: std.DoublyLinkedList.Node = .{},

        pub const State = enum {
            open,
            closing,
            closed,
        };

        pub const Settings = struct {
            /// The maximum header table size accepted by our decoder
            header_table_size: u32 = std_default_header_table_size,
            /// The maximum number of PUSH streams that may be active.
            /// Currently, this has no meaning as PUSH_PROMISEs are not supported.
            max_concurrent_streams: ?u32 = 100,
            /// The initial size of the flow control window for new streams.
            /// Up to this amount of data may be buffered without blocking.
            initial_window_size: u31 = 1 << 20, // 1MiB
            /// The size of the flow control window for the connection.
            /// This should be a sufficiently large number to limit the amount
            /// of connection flow control frames that may need to be sent for
            /// high activity connections.
            connection_window_size: u31 = 1 << 30, // 1GiB
            max_frame_size: u24 = max_frame_size_max,

            pub const max_frame_size_min = 16_384;
            pub const max_frame_size_max = 16_777_215;

            pub const std_default_header_table_size = 4096;
            pub const std_default_enable_push = 1;
            pub const std_default_initial_window_size = 65535;
            pub const std_default_max_frame_size = max_frame_size_min;
            pub const std_default_no_rfc7540_priorities = 0;

            pub const max_raw_size = @sizeOf(Frame.Raw.Setting) * 6;
            pub const std_default: Settings = .{
                .header_table_size = std_default_header_table_size,
                .max_concurrent_streams = null,
                .initial_window_size = std_default_initial_window_size,
                .max_frame_size = std_default_max_frame_size,
                .connection_window_size = std_default_initial_window_size,
            };

            pub fn apply(self: Settings, raw_settings: []const Frame.Raw.Setting) !Settings {
                var clone = self;
                for (raw_settings) |raw_setting| {
                    switch (raw_setting.id) {
                        .HEADER_TABLE_SIZE => clone.header_table_size = raw_setting.value,
                        .MAX_CONCURRENT_STREAMS => clone.max_concurrent_streams = raw_setting.value,
                        .INITIAL_WINDOW_SIZE => {
                            if (raw_setting.value < Frame.WindowUpdate.min_increment or raw_setting.value > Frame.WindowUpdate.max_increment)
                                return error.InitialWindowSize;

                            clone.initial_window_size = @intCast(raw_setting.value);
                        },
                        .MAX_FRAME_SIZE => {
                            if (raw_setting.value < max_frame_size_min or raw_setting.value > max_frame_size_max)
                                return error.MaxFrameSize;

                            clone.max_frame_size = @intCast(raw_setting.value);
                        },
                        else => {},
                    }
                }
                return clone;
            }

            pub fn toRaw(self: *const Settings, buffer: *[max_raw_size]Frame.Raw.Setting) []Frame.Raw.Setting {
                var list: std.ArrayList(Frame.Raw.Setting) = .initBuffer(buffer);

                list.appendAssumeCapacity(.{ .id = .ENABLE_PUSH, .value = 0 });
                list.appendAssumeCapacity(.{ .id = .NO_RFC7540_PRIORITIES, .value = 1 });

                if (self.header_table_size != std_default_header_table_size)
                    list.appendAssumeCapacity(.{ .id = .HEADER_TABLE_SIZE, .value = self.header_table_size });

                if (self.max_concurrent_streams) |max|
                    list.appendAssumeCapacity(.{ .id = .MAX_CONCURRENT_STREAMS, .value = max });

                if (self.initial_window_size != std_default_initial_window_size)
                    list.appendAssumeCapacity(.{ .id = .INITIAL_WINDOW_SIZE, .value = self.initial_window_size });

                if (self.max_frame_size != std_default_max_frame_size)
                    list.appendAssumeCapacity(.{ .id = .MAX_FRAME_SIZE, .value = self.max_frame_size });

                return list.items;
            }
        };

        pub const Stream = struct {
            id: StreamId,
            connection: *Connection,
            body_pipe: Pipe,
            mutex: Io.Mutex = .init,
            condition: Io.Condition = .init,
            state: std.atomic.Value(Stream.State) = .init(.idle),
            /// Stores the slices referenced in the headers list
            arena_state: std.heap.ArenaAllocator.State = .{}, // TODO: Maybe just use the gpa?
            /// The response takes ownership of this
            headers: ?[]http.Header = null,
            head_event: Io.Event = .unset,
            buffered_data: std.ArrayList(u8) = .empty,
            /// How much data is the peer allowed to send to us?
            recv_window: i32 = Connection.Settings.std_default.initial_window_size,
            /// How much data are we allowed to send to the peer?
            send_window: i32 = Connection.Settings.std_default.initial_window_size,
            node: std.DoublyLinkedList.Node = .{},

            /// Includes states defined in the spec, and some intermidate
            /// states.
            pub const State = enum(u8) {
                idle,
                receiving_cotinuations,
                receiving_continuations_end_stream, // TODO: awkward name
                /// We've received a HEADERS frame, with one or more CONTINUATIONs
                open,
                receiving_data,
                /// We've sent an END_STREAM flag
                half_closed_local,
                /// We've received an END_STREAM flag
                half_closed_remote,
                closed,
            };

            pub fn deinit(self: *Stream) void {
                const gpa = self.connection.allocator;
                var arena = self.arena_state.promote(gpa);
                arena.deinit();
                if (self.headers) |headers| gpa.free(headers);
                self.buffered_data.deinit(gpa);
                var tail_alloc: *TailAllocation = .get(self);
                tail_alloc.destroy(gpa);
            }

            /// Writes, but does not flush, a RST_STREAM frame to the connection's
            /// write buffer.
            /// The connection's `write_mutex` must be held.
            pub fn close(self: *Stream, error_code: ErrorCode) void {
                const io = self.connection.io;
                if (self.state.swap(.closed, .acq_rel) != .closed) {
                    const prev_cancel_prot = io.swapCancelProtection(.blocked);
                    defer _ = io.swapCancelProtection(prev_cancel_prot);

                    self.sendResetStreamUnflushed(error_code) catch {};
                    self.body_pipe.close(io);
                    self.condition.broadcast(io);
                }
            }

            pub fn handleFrame(self: *Stream, frame: Frame) !void {
                const gpa = self.connection.allocator;
                const io = self.connection.io;

                // try self.mutex.lock(io);
                // defer self.mutex.unlock(io);
                const state = self.state.load(.acquire);

                switch (frame) {
                    .DATA => |data| {
                        switch (state) {
                            .open => self.state.store(.receiving_data, .release),
                            .receiving_data => {},
                            else => {
                                std.debug.print("received {t} frame in {t} state\n", .{ frame, state });
                                return error.Protocol;
                            },
                        }

                        var w = self.body_pipe.writer(io, &.{});
                        try w.interface.writeAll(data.payload);
                        // try self.body_pipe.type_erased.put(io, data.payload, data.payload.len);

                        if (data.flags.END_STREAM) {
                            self.state.store(.half_closed_remote, .release);
                            self.body_pipe.close(io);
                        }

                        const frame_len = data.payload.len + (data.padding orelse 0);
                        self.recv_window -= @intCast(frame_len);
                        try self.sendWindowUpdate();
                    },
                    .HEADERS => |headers| {
                        switch (state) {
                            .open, .half_closed_local => {},
                            .receiving_data => { // trailers
                                self.body_pipe.close(io);
                                self.state.store(.open, .release);
                            },
                            else => return error.Protocol,
                        }

                        if (headers.flags.END_HEADERS) {
                            try self.decodeHeaders(headers.payload);

                            if (headers.flags.END_STREAM) {
                                self.state.store(.half_closed_remote, .release);
                                self.body_pipe.close(io);
                            } else self.state.store(.open, .release);
                        } else {
                            try self.connection.decode_buffer.appendSlice(gpa, headers.payload);
                            self.state.store(if (headers.flags.END_STREAM)
                                .receiving_continuations_end_stream
                            else
                                .receiving_cotinuations, .release);
                        }
                    },
                    .CONTINUATION => |continuation| {
                        switch (state) {
                            .receiving_cotinuations, .receiving_continuations_end_stream => {},
                            else => return error.Protocol,
                        }

                        try self.connection.decode_buffer.appendSlice(gpa, continuation.payload);
                        if (continuation.flags.END_HEADERS) {
                            defer self.buffered_data.clearAndFree(gpa);

                            try self.decodeHeaders(self.buffered_data.items);
                            if (state == .receiving_continuations_end_stream) {
                                self.state.store(.half_closed_remote, .release);
                                self.body_pipe.close(io);
                            } else self.state.store(.open, .release);
                        }
                    },
                    .RST_STREAM => |reset_stream| {
                        const address = self.connection.reader.stream.socket.address;
                        log.debug("received rst_stream stream={f}#{} error_code={}", .{ address, self.id, reset_stream.error_code });
                        if (state == .idle) return error.Protocol;
                        self.state.store(.closed, .release);
                        self.condition.broadcast(io);
                    },
                    .WINDOW_UPDATE => |window_update| {
                        const address = self.connection.reader.stream.socket.address;
                        log.debug("received window_update stream={f}#{} state={}", .{ address, self.id, state });
                        switch (state) {
                            .open,
                            .receiving_data,
                            .half_closed_remote,
                            .closed,
                            => {},
                            else => return error.Protocol,
                        }

                        if (window_update.increment < Frame.WindowUpdate.min_increment or
                            window_update.increment > Frame.WindowUpdate.max_increment)
                        {
                            try self.sendResetStream(.FLOW_CONTROL_ERROR);
                            return error.WindowUpdate;
                        }

                        const old_window = self.send_window;
                        self.send_window = std.math.add(i32, old_window, window_update.increment) catch |err| switch (err) {
                            error.Overflow => {
                                try self.sendResetStream(.FLOW_CONTROL_ERROR);
                                return error.WindowUpdate;
                            },
                        };

                        log.debug("send_window updated stream={f}#{} from={} to={}", .{
                            self.connection.reader.stream.socket.address,
                            self.id,
                            old_window,
                            self.send_window,
                        });
                    },
                    .PRIORITY => {
                        switch (state) {
                            .receiving_cotinuations, .receiving_continuations_end_stream => return error.Protocol,
                            else => {},
                        }
                    },
                    else => unreachable,
                }
            }

            fn sendWindowUpdate(self: *Stream) !void {
                if (self.recv_window <= self.connection.settings.initial_window_size / 2) {
                    const increment = self.connection.settings.initial_window_size - self.recv_window;
                    try self.connection.writeFrame(.{ .WINDOW_UPDATE = .{
                        .stream_id = self.id,
                        .increment = @intCast(increment),
                    } });
                    self.recv_window += increment;
                }
            }

            fn sendResetStream(self: *Stream, error_code: ErrorCode) !void {
                const io = self.connection.io;
                try self.connection.write_mutex.lock(io);
                defer self.condition.broadcast(io);
                defer self.connection.write_mutex.unlock(io);

                try self.sendResetStreamUnflushed(error_code);
                try self.connection.flush();
            }

            fn sendResetStreamUnflushed(self: *Stream, error_code: ErrorCode) !void {
                defer self.state.store(.closed, .release);

                try self.connection.writeFrameUnflushed(.{ .RST_STREAM = .{
                    .stream_id = self.id,
                    .error_code = error_code,
                } });
            }

            fn decodeHeaders(self: *Stream, buffer: []const u8) !void {
                self.decodeHeadersFallible(buffer) catch |err| {
                    const address = self.connection.reader.stream.socket.address;
                    log.debug("decodeHeaders failed stream={f}#{} err={}", .{ address, self.id, err });
                    return error.Compression;
                };
            }

            fn decodeHeadersFallible(self: *Stream, buffer: []const u8) !void {
                const gpa = self.connection.allocator;
                const io = self.connection.io;

                var arena_state = self.arena_state.promote(gpa);
                const arena = arena_state.allocator();
                defer self.arena_state = arena_state.state;

                var r: Io.Reader = .fixed(buffer);
                var header_list: std.ArrayList(http.Header) = .empty;
                defer header_list.deinit(gpa);

                {
                    while (r.seek < r.end) {
                        const entry = try HPACK.Decoder.decodeField(&self.connection.decode_table, &r, arena);
                        try header_list.append(gpa, .{ .name = entry.name, .value = entry.value });
                    }
                }

                const items = try header_list.toOwnedSlice(gpa);
                errdefer gpa.free(items);

                {
                    try self.mutex.lock(io);
                    defer self.mutex.unlock(io);
                    self.headers = items;
                }
                self.condition.signal(io);
            }

            pub const SendHeadersOptions = struct {
                bodiless: bool = false,
            };

            pub fn sendHeaders(connection: *Connection, headers: []const []const http.Header, options: SendHeadersOptions) !*Stream {
                const gpa = connection.allocator;
                const io = connection.io;
                const table = &connection.encode_table;

                var aw: Io.Writer.Allocating = .init(gpa);
                defer aw.deinit();

                try connection.write_mutex.lock(io);
                defer connection.write_mutex.unlock(io);

                var stream = try connection.reserveStream();
                errdefer connection.releaseStream(stream);

                // try stream.mutex.lock(io);
                // defer stream.mutex.unlock(io);

                for (headers) |chunk| {
                    for (chunk) |header| {
                        try HPACK.Encoder.encodeField(table, gpa, &aw.writer, .{
                            .name = header.name,
                            .value = header.value,
                        }, .{});
                    }
                }
                const encoded = aw.written();

                const max_frame_size = connection.peer_settings.max_frame_size;
                const multiple_chunks = encoded.len > max_frame_size;
                var it = std.mem.window(u8, encoded, max_frame_size, max_frame_size);
                {
                    const first = it.next().?;
                    try connection.writeFrameUnflushed(.{ .HEADERS = .{
                        .stream_id = stream.id,
                        .flags = .{
                            .END_STREAM = options.bodiless and !multiple_chunks,
                            .END_HEADERS = !multiple_chunks,
                        },
                        .payload = first,
                    } });
                }

                while (it.next()) |chunk| {
                    const end_headers = it.index == null;
                    try connection.writeFrameUnflushed(.{ .CONTINUATION = .{
                        .stream_id = stream.id,
                        .flags = .{
                            .END_HEADERS = end_headers,
                        },
                        .payload = chunk,
                    } });
                }

                if (options.bodiless and multiple_chunks) {
                    try connection.writeFrameUnflushed(.{ .DATA = .{
                        .stream_id = stream.id,
                        .flags = .{ .END_STREAM = true },
                        .payload = &.{},
                    } });
                }

                try connection.flush();

                stream.state.store(if (options.bodiless)
                    .half_closed_local
                else
                    .open, .release);

                return stream;
            }
        };

        pub fn create(client: *Client, stream: net.Stream, remote_host: net.HostName, port: u16) Allocator.Error!*Connection {
            const host_len: u8 = @intCast(remote_host.bytes.len);
            var tail_alloc = try TailAllocation.create(
                Connection,
                client.allocator,
                (host_len + client.read_buffer_size + client.write_buffer_size) * @sizeOf(u8),
                .of(u8),
            );
            errdefer tail_alloc.destroy(client.allocator);

            const encode_buffer = try client.allocator.alloc(u8, Settings.std_default.header_table_size);
            errdefer client.allocator.free(encode_buffer);

            const decode_buffer = try client.allocator.alloc(u8, Settings.std_default.header_table_size);
            errdefer client.allocator.free(decode_buffer);

            @memcpy(tail_alloc.tail()[0..host_len], remote_host.bytes);
            const stream_reader = stream.reader(client.io, tail_alloc.tail()[host_len..][0..client.read_buffer_size]);
            const stream_writer = stream.writer(client.io, tail_alloc.tail()[host_len..][client.read_buffer_size..][0..client.write_buffer_size]);

            const connection: *Connection = @ptrCast(@alignCast(tail_alloc.ctxPointer()));
            connection.* = .{
                .io = client.io,
                .allocator = client.allocator,
                .reader = stream_reader,
                .writer = stream_writer,
                .host_len = host_len,
                .port = port,
                .encode_table = .init(encode_buffer),
                .decode_table = .init(decode_buffer),
            };
            return connection;
        }

        pub const HandshakeError = Io.Writer.Error || Io.ConcurrentError || Io.Cancelable;
        pub fn handshake(self: *Connection, settings: Settings) HandshakeError!void {
            self.pending_settings = settings;

            var buffer: [Settings.max_raw_size]Frame.Raw.Setting = undefined;
            const items = settings.toRaw(&buffer);

            try self.writer.interface.writeAll(preface);
            try self.writeFrame(.{ .SETTINGS = .{
                .flags = .{},
                .payload = items,
            } });

            self.reader_future = try self.io.concurrent(readWorker, .{self});
        }

        pub fn deinit(self: *Connection) void {
            if (self.reader_future) |*future|
                future.cancel(self.io) catch {};
            self.reader.stream.shutdown(self.io, .both) catch {};
            self.reader.stream.close(self.io);

            self.allocator.free(self.encode_table.buffer);
            self.allocator.free(self.decode_table.buffer);

            while (self.streams.popFirst()) |node| {
                const stream: *Stream = @alignCast(@fieldParentPtr("node", node));
                stream.deinit();
            }
            // this frees all pointers in self.streams
            self.stream_pool.deinit(self.allocator);

            var tail_alloc = TailAllocation.get(self);
            tail_alloc.destroy(self.allocator);
        }

        pub fn host(self: *Connection) net.HostName {
            var tail_alloc = TailAllocation.get(self);
            const host_bytes = tail_alloc.tail()[0..self.host_len];
            return .{ .bytes = host_bytes };
        }

        // TODO: writing should be done on a seperate thread
        fn writeFrame(self: *Connection, frame: Frame) !void {
            try self.write_mutex.lock(self.io);
            defer self.write_mutex.unlock(self.io);

            try self.writeFrameUnflushed(frame);
            try self.writer.interface.flush();
        }

        /// write_mutex must be held
        fn writeFrameUnflushed(self: *Connection, frame: Frame) !void {
            if (self.closed_event.isSet()) return error.WriteFailed;

            try frame.write(&self.writer.interface);
            log.debug("wrote frame connection={f} frame={}", .{ self.writer.stream.socket.address, frame });
        }

        /// write_mutex must be held
        fn flush(self: *Connection) !void {
            if (self.closed_event.isSet()) return error.WriteFailed;

            try self.writer.interface.flush();
        }

        const ReserveStreamError = Allocator.Error || error{ OutOfStreams, Closed };
        /// write_mutex must be held
        fn reserveStream(self: *Connection) ReserveStreamError!*Stream {
            if (self.closed_event.isSet()) return error.Closed;

            const id = self.next_stream_id orelse return error.OutOfStreams;
            const stream = try self.createStream(id);
            self.next_stream_id = id.next(.client);
            return stream;
        }

        /// write_mutex must be held
        fn releaseStream(self: *Connection, stream: *Stream) void {
            self.streams.remove(&stream.node);
            stream.deinit();
            // self.stream_pool.destroy(stream);
        }

        fn sendGoAway(self: *Connection, error_code: ErrorCode, debug_message: []const u8) void {
            {
                self.write_mutex.lockUncancelable(self.io);
                defer self.write_mutex.unlock(self.io);

                self.sendGoAwayLocked(error_code, debug_message);
            }
        }

        /// write_mutex must be held
        fn sendGoAwayLocked(self: *Connection, error_code: ErrorCode, debug_message: []const u8) void {
            if (self.closed_event.isSet()) return;

            const write = write: {
                self.writeFrameUnflushed(.{ .GOAWAY = .{
                    .last_stream_id = self.last_processed_stream_id,
                    .payload = debug_message,
                    .error_code = error_code,
                } }) catch |err| break :write err;
                self.flush() catch |err| break :write err;
                log.debug("sent goaway error_code={} message={s}", .{ error_code, debug_message });
            };
            write catch {};

            self.error_code = error_code;
            self.state = .closed;
            self.closed_event.set(self.io);
        }

        const ReadWorkerError = @typeInfo(@typeInfo(@TypeOf(readWorker)).@"fn".return_type.?).error_union.error_set;
        pub fn readWorker(self: *Connection) !void {
            var frame_buffer = try self.allocator.alloc(u8, Settings.std_default_max_frame_size);
            defer self.allocator.free(frame_buffer);

            // TODO: timeout
            var rwait_for_goaway = true;
            defer while (rwait_for_goaway) {
                const frame = (Frame.read(&self.reader.interface, frame_buffer) catch break) orelse continue;
                const address = self.reader.stream.socket.address;
                log.debug("received frame connection={f} frame={t}", .{ address, frame });
                rwait_for_goaway = frame != .GOAWAY;
            };

            defer {
                const prev_cancel_prot = self.io.swapCancelProtection(.blocked);
                defer _ = self.io.swapCancelProtection(prev_cancel_prot);
                self.write_mutex.lockUncancelable(self.io);
                defer self.write_mutex.unlock(self.io);

                var first = self.streams.first;
                while (first != null) {
                    const stream: *Stream = @alignCast(@fieldParentPtr("node", first.?));
                    stream.close(self.error_code);
                    first = first.?.next;
                }

                self.writer.interface.flush() catch {};
            }

            var group: Io.Group = .init;
            defer group.cancel(self.io);

            while (true) {
                const frame = Frame.read(&self.reader.interface, frame_buffer) catch |err| switch (err) {
                    error.Size => {
                        self.sendGoAway(.FRAME_SIZE_ERROR, "received a frame that was too large or had an incorrect size");
                        return error.Size;
                    },
                    error.Protocol => {
                        self.sendGoAway(.PROTOCOL_ERROR, "invalid frame");
                        return error.Protocol;
                    },
                    error.ReadFailed => {
                        switch (self.reader.err.?) {
                            error.Canceled => self.sendGoAway(.NO_ERROR, ""),
                            else => rwait_for_goaway = false,
                        }
                        return self.reader.err.?;
                    },
                    error.EndOfStream => {
                        rwait_for_goaway = false;
                        return error.EndOfStream;
                    },
                } orelse continue; // unsupported frame type, ignore it
                self.handleFrame(&group, frame, &frame_buffer) catch |err| switch (err) {
                    error.OutOfMemory, error.WriteFailed => {
                        self.sendGoAway(.INTERNAL_ERROR, "");
                        return err;
                    },
                    error.Canceled => {
                        self.sendGoAway(.NO_ERROR, "");
                        return error.Canceled;
                    },
                    error.GoAway => {
                        rwait_for_goaway = false;
                        return err;
                    },
                    else => return err,
                };
            }
        }

        pub fn handleFrame(self: *Connection, group: *Io.Group, frame: Frame, frame_buffer: *[]u8) !void {
            _ = group;
            const address = self.reader.stream.socket.address;
            log.debug("received frame connection={f} frame={t}", .{ address, frame });

            switch (frame) {
                .GOAWAY => |goaway_frame| {
                    self.state = .closing;
                    self.error_code = goaway_frame.error_code;
                    self.sendGoAway(.NO_ERROR, "");
                    return error.GoAway;
                },
                .SETTINGS => |settings_frame| {
                    if (settings_frame.flags.ACK) {
                        try self.write_mutex.lock(self.io);
                        defer self.write_mutex.unlock(self.io);

                        if (self.pending_settings == null) {
                            self.sendGoAway(.PROTOCOL_ERROR, "settings ACK received with no inflight settings");
                            return error.GoAway;
                        }

                        const old_settings = self.settings;
                        self.settings = self.pending_settings.?;
                        self.pending_settings = null;

                        if (old_settings.max_frame_size != self.settings.max_frame_size) {
                            if (self.allocator.remap(frame_buffer.*, self.settings.max_frame_size)) |buffer|
                                frame_buffer.* = buffer
                            else {
                                const new_buffer = try self.allocator.alloc(u8, self.settings.max_frame_size);
                                self.allocator.free(frame_buffer.*);
                                frame_buffer.* = new_buffer;
                            }
                            log.debug("recv max_frame_size updated from={} to={}", .{ old_settings.max_frame_size, self.settings.max_frame_size });
                        }

                        {
                            const old_window = self.recv_window;
                            const difference: i32 = self.settings.connection_window_size - old_settings.connection_window_size;
                            self.recv_window = std.math.add(i32, self.recv_window, difference) catch |err| switch (err) {
                                error.Overflow => unreachable,
                            };
                            if (old_window != self.recv_window) {
                                try self.writeFrameUnflushed(.{ .WINDOW_UPDATE = .{
                                    .stream_id = .zero,
                                    .increment = @intCast(difference),
                                } });
                                try self.flush();
                                log.debug("recv_window updated connection={f} from={} to={}", .{ address, old_window, self.recv_window });
                            }
                        }

                        var first = self.streams.first;
                        while (first != null) {
                            const stream: *Stream = @alignCast(@fieldParentPtr("node", first.?));
                            first = first.?.next;
                            const old_window = stream.recv_window;
                            const difference: i32 = self.settings.initial_window_size - old_window;
                            stream.recv_window = std.math.add(i32, stream.recv_window, difference) catch |err| switch (err) {
                                error.Overflow => unreachable,
                            };
                            if (old_window != self.recv_window)
                                log.debug("recv_window updated stream={f}#{} from={} to={}", .{ address, stream.id, old_window, stream.recv_window });
                        }

                        // try self.write_mutex.lock(self.io);
                        // defer self.write_mutex.unlock(self.io);

                        const old_max_capacity = self.encode_table.max_capacity;
                        self.encode_table.setMaxCapacity(self.settings.header_table_size);
                        if (old_max_capacity != self.encode_table.max_capacity) {
                            if (self.allocator.remap(self.encode_table.buffer, self.encode_table.max_capacity)) |buffer| {
                                self.encode_table.buffer = buffer;
                            } else {
                                const new_buffer = try self.allocator.alloc(u8, self.encode_table.max_capacity);
                                @memcpy(new_buffer[0..self.encode_table.end], self.encode_table.buffer[0..self.encode_table.end]);
                                self.allocator.free(self.encode_table.buffer);
                                self.encode_table.buffer = new_buffer;
                            }

                            log.debug("encode_table.max_capacity updated from={} to={}", .{ old_max_capacity, self.encode_table.max_capacity });
                        }

                        return;
                    }

                    const new_settings = self.peer_settings.apply(settings_frame.payload) catch |err| switch (err) {
                        error.InitialWindowSize => {
                            self.sendGoAway(.FLOW_CONTROL_ERROR, "invalid SETTINGS_INITIAL_WINDOW_SIZE");
                            return error.PeerSettings;
                        },
                        error.MaxFrameSize => {
                            self.sendGoAway(.PROTOCOL_ERROR, "invalid SETTINGS_MAX_FRAME_SIZE");
                            return error.PeerSettings;
                        },
                    };

                    {
                        const old_max_capacity = self.decode_table.max_capacity;
                        self.decode_table.setMaxCapacity(new_settings.header_table_size);
                        if (old_max_capacity != self.decode_table.max_capacity) {
                            if (self.allocator.remap(self.decode_table.buffer, self.decode_table.max_capacity)) |buffer| {
                                self.decode_table.buffer = buffer;
                            } else {
                                const new_buffer = try self.allocator.alloc(u8, self.decode_table.max_capacity);
                                @memcpy(new_buffer[0..self.decode_table.end], self.decode_table.buffer[0..self.decode_table.end]);
                                self.allocator.free(self.decode_table.buffer);
                                self.decode_table.buffer = new_buffer;
                            }

                            log.debug("decode_table.max_capacity updated from={} to={}", .{ old_max_capacity, self.decode_table.max_capacity });
                        }
                    }

                    {
                        try self.write_mutex.lock(self.io);
                        defer self.write_mutex.unlock(self.io);

                        if (new_settings.initial_window_size != self.peer_settings.initial_window_size) {
                            const old: i32 = self.peer_settings.initial_window_size;
                            const new: i32 = new_settings.initial_window_size;

                            const old_window = self.send_window;
                            self.send_window = std.math.add(i32, self.send_window, new - old) catch |err| switch (err) {
                                error.Overflow => {
                                    self.sendGoAwayLocked(.FLOW_CONTROL_ERROR, "invalid SETTINGS_INITIAL_WINDOW_SIZE: new size causes overflow");
                                    return error.PeerSettings;
                                },
                            };
                            log.debug("send_window updated old_size={} new_size={} from={} to={}", .{ old, new, old_window, self.send_window });
                        }

                        self.peer_settings = new_settings;
                        try self.writeFrameUnflushed(.{ .SETTINGS = .{
                            .flags = .{ .ACK = true },
                            .payload = &.{},
                        } });
                        try self.flush();
                    }
                },
                .PING => |ping_frame| {
                    if (ping_frame.flags.ACK) return;

                    try self.writeFrame(.{ .PING = .{
                        .flags = .{ .ACK = true },
                        .payload = ping_frame.payload,
                    } });
                },
                .PRIORITY => |priority| {
                    const stream = self.getExistingStream(priority.stream_id) orelse return;
                    try self.forwardToStream(stream, frame);
                    // group.async(self.io, forwardToStream, .{ self, stream, frame });
                },
                .WINDOW_UPDATE => |window_update| {
                    if (window_update.stream_id.eql(StreamId.zero)) {
                        if (window_update.increment < Frame.WindowUpdate.min_increment or
                            window_update.increment > Frame.WindowUpdate.max_increment)
                        {
                            self.sendGoAway(.FLOW_CONTROL_ERROR, "invalid WINDOW_UPDATE");
                            return error.WindowUpdate;
                        }

                        try self.write_mutex.lock(self.io);
                        defer self.write_mutex.unlock(self.io);

                        const old_window = self.send_window;
                        self.send_window = std.math.add(i32, old_window, window_update.increment) catch |err| switch (err) {
                            error.Overflow => {
                                self.sendGoAwayLocked(.FLOW_CONTROL_ERROR, "invalid WINDOW_UPDATE: new size causes overflow");
                                return error.WindowUpdate;
                            },
                        };
                        log.debug("send_window updated incr={} from={} to={}", .{ window_update.increment, old_window, self.send_window });
                        return;
                    }

                    const stream = stream: {
                        try self.write_mutex.lock(self.io);
                        defer self.write_mutex.unlock(self.io);

                        break :stream self.getExistingStream(window_update.stream_id) orelse {
                            self.sendGoAway(.PROTOCOL_ERROR, "WINDOW_UPDATE on fresh stream");
                            return error.WindowUpdate;
                        };
                    };

                    try self.forwardToStream(stream, frame);
                    // group.async(self.io, forwardToStream, .{ self, stream, frame });
                },
                .DATA, .HEADERS, .CONTINUATION, .RST_STREAM => {
                    const stream_id = switch (frame) {
                        .DATA => |data| data.stream_id,
                        .HEADERS => |headers| headers.stream_id,
                        .CONTINUATION => |continuation| continuation.stream_id,
                        .RST_STREAM => |reset_stream| reset_stream.stream_id,
                        else => unreachable,
                    };

                    const refuseStream = struct {
                        fn refuseStream(connection: *Connection, id: StreamId) !void {
                            try connection.writeFrame(.{ .RST_STREAM = .{
                                .stream_id = id,
                                .error_code = .REFUSED_STREAM,
                            } });
                        }
                    }.refuseStream;

                    // TODO: spec compliance, we need to track how many concurrent streams
                    // are active and prevent exceeding the peer's limit
                    const stream = stream: {
                        try self.write_mutex.lock(self.io);
                        defer self.write_mutex.unlock(self.io);

                        break :stream self.getStream(stream_id) catch |err| switch (err) {
                            error.OutOfMemory => return refuseStream(self, stream_id),
                        };
                    };

                    try self.forwardToStream(stream, frame);
                },
            }
        }

        fn sendWindowUpdateLocked(self: *Connection) !void {
            if (self.recv_window <= self.settings.connection_window_size / 2) {
                const increment = self.settings.connection_window_size - self.recv_window;
                try self.writeFrameUnflushed(.{ .WINDOW_UPDATE = .{
                    .stream_id = .zero,
                    .increment = @intCast(increment),
                } });
                try self.flush();
                self.recv_window += increment;
            }
        }

        fn getStream(self: *Connection, id: StreamId) Allocator.Error!*Stream {
            if (self.getExistingStream(id)) |stream| return stream;
            return self.createStream(id);
        }

        fn getExistingStream(self: *Connection, id: StreamId) ?*Stream {
            var first = self.streams.first;
            while (first != null) {
                const stream: *Stream = @alignCast(@fieldParentPtr("node", first.?));
                if (stream.id == id) return stream;
                first = first.?.next;
            }
            return null;
        }

        fn createStream(self: *Connection, id: StreamId) !*Stream {
            const buffer_size = if (self.pending_settings) |settings|
                settings.initial_window_size
            else
                self.settings.initial_window_size;

            var tail_alloc = try TailAllocation.create(
                Stream,
                self.allocator,
                buffer_size * @sizeOf(u8),
                .of(u8),
            );
            const stream: *Stream = @ptrCast(@alignCast(tail_alloc.ctxPointer()));

            stream.* = .{
                .id = id,
                .connection = self,
                .body_pipe = .buffered(tail_alloc.tail()),
                .recv_window = self.settings.initial_window_size,
                .send_window = self.peer_settings.initial_window_size,
            };
            self.streams.prepend(&stream.node);
            return stream;
        }

        fn forwardToStream(self: *Connection, stream: *Stream, frame: Frame) Io.Cancelable!void {
            stream.handleFrame(frame) catch |err| switch (err) {
                error.Compression => {
                    self.sendGoAway(.COMPRESSION_ERROR, "invalid header field data");
                    return;
                },
                error.Protocol => {
                    var buffer: [1024]u8 = undefined;
                    const message = std.fmt.bufPrint(&buffer, "protocol violation on stream {}", .{stream.id}) catch |fmt_err| switch (fmt_err) {
                        error.NoSpaceLeft => unreachable,
                    };
                    self.sendGoAway(.PROTOCOL_ERROR, message);
                    return;
                },
                error.WindowUpdate => {
                    var buffer: [1024]u8 = undefined;
                    const message = std.fmt.bufPrint(&buffer, "invalid WINDOW_UPDATE on stream {}", .{stream.id}) catch |fmt_err| switch (fmt_err) {
                        error.NoSpaceLeft => unreachable,
                    };
                    self.sendGoAway(.FLOW_CONTROL_ERROR, message);
                    return;
                },
                error.WriteFailed => {
                    try self.write_mutex.lock(self.io);
                    defer self.write_mutex.unlock(self.io);
                    if (self.writer.err) |writer_err|
                        switch (writer_err) {
                            error.Canceled => return error.Canceled,
                            else => {},
                        };
                },
                error.Canceled => return error.Canceled,
                error.OutOfMemory => {
                    stream.close(.INTERNAL_ERROR);
                },
            };

            switch (frame) {
                .DATA => |data| {
                    try self.write_mutex.lock(self.io);
                    defer self.write_mutex.unlock(self.io);

                    const frame_len = data.payload.len + (data.padding orelse 0);
                    self.recv_window -= @intCast(frame_len);
                    self.sendWindowUpdateLocked() catch |err| switch (err) {
                        error.WriteFailed => {
                            if (self.writer.err) |writer_err|
                                switch (writer_err) {
                                    error.Canceled => return error.Canceled, // swallowing canceled is illegal in 67 countries
                                    else => {},
                                };
                        },
                    };
                },
                else => {},
            }
        }
    };

    pub const Request = struct {
        uri: Uri,
        method: http.Method,
        connection: *Connection,
        /// Must outlive the Request
        headers: []const http.Header,
        /// Initialied when the request is sent
        stream: *Connection.Stream = undefined,

        /// Must only be called if the request is sent.
        pub fn deinit(self: *Request) void {
            const io = self.connection.io;
            const prev_cancel_prot = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(prev_cancel_prot);

            self.connection.write_mutex.lock(io) catch |err| switch (err) {
                error.Canceled => unreachable,
            };
            defer self.connection.write_mutex.unlock(io);
            self.stream.close(.NO_ERROR);
            self.connection.flush() catch {};
        }

        /// Asserts the request's method doesn't take a body
        pub fn sendBodiless(self: *Request, uri_buffer: []u8) !void {
            assert(!self.method.requestHasBody());

            var psuedo_headers: [4]http.Header = undefined;
            var psuedo_headers_len: usize = 0;

            psuedo_headers[0] = .{ .name = ":method", .value = @tagName(self.method) };
            psuedo_headers[1] = .{ .name = ":scheme", .value = self.uri.scheme };
            psuedo_headers_len += 2;

            var w: Io.Writer = .fixed(uri_buffer);
            self.uri.writeToStream(&w, .{ .authority = true }) catch |err| switch (err) {
                error.WriteFailed => return error.NoSpaceLeft,
            };
            const authority = w.buffered();
            if (authority.len > 0) {
                psuedo_headers[2] = .{ .name = ":authority", .value = authority };
                psuedo_headers_len += 1;
            }

            if (self.method != .CONNECT) {
                if (self.uri.path.isEmpty() and self.method == .OPTIONS) {
                    psuedo_headers[3] = .{ .name = ":path", .value = "*" };
                    psuedo_headers_len += 1;
                } else {
                    self.uri.writeToStream(&w, .{
                        .path = true,
                        .query = true,
                    }) catch |err| switch (err) {
                        error.WriteFailed => return error.NoSpaceLeft,
                    };
                    const path = w.buffered()[authority.len..];
                    psuedo_headers[3] = .{ .name = ":path", .value = path };
                    psuedo_headers_len += 1;
                }
            }

            self.stream = try Connection.Stream.sendHeaders(
                self.connection,
                &.{ psuedo_headers[0..psuedo_headers_len], self.headers },
                .{ .bodiless = true },
            );
        }

        /// Must only be called after sucessfully sending the request.
        pub fn receiveHead(self: *Request) !Response {
            const io = self.connection.io;

            try self.stream.mutex.lock(io);
            defer self.stream.mutex.unlock(io);
            while (self.stream.headers == null) {
                if (self.stream.state.load(.acquire) == .closed) return error.ReadFailed;
                try self.stream.condition.wait(io, &self.stream.mutex);
            }

            const headers = self.stream.headers.?;
            const status: http.Status = for (headers) |header| {
                if (std.mem.eql(u8, header.name, ":status")) {
                    const status_int = std.fmt.parseUnsigned(@typeInfo(http.Status).@"enum".tag_type, header.value, 10) catch |err| switch (err) {
                        error.Overflow, error.InvalidCharacter => @panic("todo"),
                    };
                    break @enumFromInt(status_int);
                }
            } else unreachable;

            defer self.stream.headers = null;
            return .{
                .request = self,
                .status = status,
                .headers = headers,
            };
        }
    };

    pub const Response = struct {
        request: *Request,
        status: http.Status,
        headers: []const http.Header,

        pub fn deinit(self: *Response) void {
            self.request.connection.allocator.free(self.headers);
        }

        pub fn reader(self: *Response, buffer: []u8) Pipe.Reader {
            return self.request.stream.body_pipe.reader(self.request.connection.io, buffer);
        }
    };

    pub fn deinit(self: *Client) void {
        while (self.connections.popFirst()) |node| {
            var connection: *Connection = @alignCast(@fieldParentPtr("client_node", node));
            connection.deinit();
        }

        self.* = undefined;
    }

    pub const ConnectTcpOptions = struct {
        host: net.HostName,
        port: u16,
        settings: Connection.Settings = .{},
    };

    pub const ConnectTcpError = net.HostName.ConnectError || Allocator.Error || Connection.HandshakeError;
    pub fn connectTcpOptions(self: *Client, options: ConnectTcpOptions) ConnectTcpError!*Connection {
        const io = self.io;
        const host = options.host;
        const port = options.port;

        try self.mutex.lock(io);
        defer self.mutex.unlock(io);

        if (self.findConnection(.{
            .host = host,
            .port = port,
        })) |conn| return conn;

        var stream = try host.connect(io, port, .{ .mode = .stream });
        errdefer stream.close(io);

        const connection = try Connection.create(self, stream, host, port);
        errdefer connection.deinit();
        try connection.handshake(options.settings);

        self.connections.append(&connection.client_node);
        return connection;
    }

    /// `connection`'s lifecycle will no longer be tied to the client.
    /// `mutex` must be held.
    pub fn release(self: *Client, connection: *Connection) void {
        self.connections.remove(&connection.client_node);
    }

    pub const RequestOptions = struct {
        /// An existing connection belonging to the client.
        /// If null (default), an existing connection is used if one exists,
        /// otherwise, attempts to connect with the provided `settings`.
        connection: ?*Connection = null,
        /// Must outlive the request.
        headers: []const http.Header = &.{},
        /// Only used when creating a new connection.
        settings: Connection.Settings = .{},
    };
    pub fn request(self: *Client, method: http.Method, uri: Uri, options: RequestOptions) !Request {
        const connection = options.connection orelse connection: {
            var buffer: [net.HostName.max_len]u8 = undefined;
            const host = try uri.getHost(&buffer);
            break :connection try self.connectTcpOptions(.{
                .host = host,
                .port = uri.port orelse 80,
                .settings = options.settings,
            });
        };

        return .{
            .uri = uri,
            .method = method,
            .connection = connection,
            .headers = options.headers,
        };
    }

    const FindCriteria = struct {
        host: net.HostName,
        port: u16,
    };
    fn findConnection(self: *Client, criteria: FindCriteria) ?*Connection {
        var first = self.connections.first;
        while (first != null) {
            var connection: *Connection = @alignCast(@fieldParentPtr("client_node", first.?));
            if (connection.host().eql(criteria.host) and connection.port == criteria.port) return connection;
            first = first.?.next;
        }
        return null;
    }
};

test {
    std.testing.refAllDecls(@This());
    _ = util;
    _ = Huffman.table;
    _ = HPACK.Table.static_entries;
}

test "StreamId.next" {
    try std.testing.expectEqual(StreamId.fromInt(1), StreamId.zero.next(.client));
    try std.testing.expectEqual(StreamId.fromInt(1), StreamId.fromInt(0).next(.client));
    try std.testing.expectEqual(StreamId.fromInt(3), StreamId.fromInt(1).next(.client));
    try std.testing.expectEqual(null, StreamId.max.next(.client));
}

test "HPACK DynamicTable" {
    const gpa = std.testing.allocator;

    const buffer = try gpa.alloc(u8, 86);
    defer gpa.free(buffer);

    var table: HPACK.Table = .init(buffer);
    // entry_size = 44
    table.add(.{ .name = ":method", .value = "PATCH" });
    // entry_size = 42
    table.add(.{ .name = ":path", .value = "/app" });
    try std.testing.expectEqual(2, table.len);
    try std.testing.expectEqual(HPACK.Table.static_entries.len + 2, table.totalLen());
    try std.testing.expectEqual(4, table.getIndex(":path", null).?.index);
    try std.testing.expectEqual(2, table.getIndex(":method", "GET").?.index);
    try std.testing.expectEqual(null, table.getIndex(":method", "OPTIONS"));

    try std.testing.expectError(error.OutOfRange, table.get(HPACK.Table.static_entries.len + 3));
    try std.testing.expectError(error.Resize, table.resize(128));

    {
        const entry = try table.get(2);
        try std.testing.expectEqualStrings(":method", entry.name);
        try std.testing.expectEqualStrings("GET", entry.value);
    }

    try table.resize(44);
    try std.testing.expectEqual(1, table.len);
    try table.resize(86);

    table.add(.{ .name = ":authority", .value = "www.example.com" });
    try std.testing.expectEqual(1, table.len);

    {
        const entry = try table.get(table.totalLen());
        try std.testing.expectEqualStrings(":authority", entry.name);
        try std.testing.expectEqualStrings("www.example.com", entry.value);
    }

    // the total size of this entry exceeds 80 bytes
    table.add(.{
        .name = "x-my-very-long-header-wow-wow-wow",
        .value = "super easy, barely an inconvenience!",
    });
    try std.testing.expectEqual(0, table.len);
}

test "HPACK integer representation" {
    const Decoder = HPACK.Decoder;
    const Encoder = HPACK.Encoder;
    const gpa = std.testing.allocator;

    {
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        try Encoder.encodeInt(usize, &w.writer, 5, 0x0, 10);
        var r: Io.Reader = .fixed(w.written());
        try std.testing.expectEqual(10, try Decoder.decodeInt(usize, &r, 5));
    }

    {
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();
        try Encoder.encodeInt(usize, &w.writer, 5, 0x2, 1337);
        var r: Io.Reader = .fixed(w.written());
        try std.testing.expectEqual(1337, try Decoder.decodeInt(usize, &r, 5));
    }

    {
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        // TODO: Assert that repr_bits fit in prefix_len
        try Encoder.encodeInt(usize, &w.writer, 8, 0x4, 42);
        var r: Io.Reader = .fixed(w.written());
        try std.testing.expectEqual(42, try Decoder.decodeInt(usize, &r, 8));
    }
}

test "HPACK string representation" {
    const Decoder = HPACK.Decoder;
    const Encoder = HPACK.Encoder;
    const gpa = std.testing.allocator;
    // Taken from: https://httpwg.org/specs/rfc7541.html#request.examples.with.huffman.coding
    const literal = "www.example.com";
    const encoded = [_]u8{ 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    const literal_encoded = [1]u8{@intCast(literal.len)} ++ literal;

    {
        var r: Io.Reader = .fixed(&encoded);
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        try Decoder.decodeStr(usize, &r, &w.writer);
        try std.testing.expectEqualStrings("www.example.com", w.written());
    }

    {
        var r: Io.Reader = .fixed(literal_encoded);
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        try Decoder.decodeStr(usize, &r, &w.writer);
        try std.testing.expectEqualStrings("www.example.com", w.written());
    }

    {
        var r: Io.Reader = .fixed(literal);
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        try Huffman.encode(&r, &w.writer, .unlimited);

        var e_w: Io.Writer.Allocating = .init(gpa);
        defer e_w.deinit();
        try Encoder.encodeStr(&e_w.writer, w.written(), .{ .huffman_encoded = true });

        try std.testing.expectEqualSlices(u8, &encoded, e_w.written());
    }
}

test "Huffman encoding and decoding" {
    const gpa = std.testing.allocator;

    // Taken from: https://httpwg.org/specs/rfc7541.html#request.examples.with.huffman.coding
    const literal = "www.example.com";
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };

    {
        var r: Io.Reader = .fixed(literal);
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        try Huffman.encode(&r, &w.writer, .unlimited);
        try std.testing.expectEqualSlices(u8, &encoded, w.written());
    }

    {
        var r: Io.Reader = .fixed(&encoded);
        var w: Io.Writer.Allocating = .init(gpa);
        defer w.deinit();

        try Huffman.decode(&r, &w.writer, .unlimited);
        try std.testing.expectEqualSlices(u8, literal, w.written());
    }
}

test "Huffman fuzz" {
    const gpa = std.testing.allocator;

    const Context = struct {
        fn testOne(_: @This(), input: []const u8) anyerror!void {
            var arena_instance = std.heap.ArenaAllocator.init(gpa);
            defer arena_instance.deinit();
            const arena = arena_instance.allocator();

            var prng = std.Random.DefaultPrng.init(seed: {
                var seed: u64 = 0;
                var seed_bytes = std.mem.asBytes(&seed);
                const len = if (input.len < seed_bytes.len) input.len else seed_bytes.len;
                @memcpy(seed_bytes[0..len], input[0..len]);
                break :seed seed;
            });
            const rand = prng.random();
            const len = rand.intRangeAtMost(usize, 0, 1 << 24);
            const buffer = try arena.alloc(u8, len);
            prng.fill(buffer);

            var w: Io.Writer.Allocating = .init(arena);

            {
                var r: Io.Reader = .fixed(buffer);
                try Huffman.encode(&r, &w.writer, .unlimited);
            }
            const encoded = try w.toOwnedSlice();

            {
                var r: Io.Reader = .fixed(encoded);
                try Huffman.decode(&r, &w.writer, .unlimited);
            }
            const decoded = w.written();

            try std.testing.expectEqualSlices(u8, buffer, decoded);
        }
    };

    try std.testing.fuzz(Context{}, Context.testOne, .{});
}

test "HPACK decodeField" {
    const Decoder = HPACK.Decoder;
    const gpa = std.testing.allocator;

    const table_buffer = try gpa.alloc(u8, 256);
    defer gpa.free(table_buffer);

    var table: HPACK.Table = .init(table_buffer);

    {
        defer table.clear();

        // static index 2 encoded as an indexed field
        // https://httpwg.org/specs/rfc7541.html#n-indexed-header-field
        const encoded = [_]u8{0x82};

        var r: Io.Reader = .fixed(&encoded);
        const entry = try Decoder.decodeField(&table, &r, gpa);
        defer gpa.free(entry.name);
        defer gpa.free(entry.value);

        try std.testing.expectEqualStrings(":method", entry.name);
        try std.testing.expectEqualStrings("GET", entry.value);
    }

    {
        var buffer: [256]u8 = undefined;
        var encoded = try std.fmt.hexToBytes(
            &buffer,
            // https://httpwg.org/specs/rfc7541.html#n-first-response_1
            "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
        );
        var r: Io.Reader = .fixed(encoded);

        {
            const entry = try Decoder.decodeField(&table, &r, gpa);
            defer gpa.free(entry.name);
            defer gpa.free(entry.value);

            try std.testing.expectEqualStrings(":status", entry.name);
            try std.testing.expectEqualStrings("302", entry.value);
        }

        {
            const entry = try Decoder.decodeField(&table, &r, gpa);
            defer gpa.free(entry.name);
            defer gpa.free(entry.value);

            try std.testing.expectEqualStrings("cache-control", entry.name);
            try std.testing.expectEqualStrings("private", entry.value);
        }

        {
            const entry = try Decoder.decodeField(&table, &r, gpa);
            defer gpa.free(entry.name);
            defer gpa.free(entry.value);

            try std.testing.expectEqualStrings("date", entry.name);
            try std.testing.expectEqualStrings("Mon, 21 Oct 2013 20:13:21 GMT", entry.value);
        }

        {
            const entry = try Decoder.decodeField(&table, &r, gpa);
            defer gpa.free(entry.name);
            defer gpa.free(entry.value);

            try std.testing.expectEqualStrings("location", entry.name);
            try std.testing.expectEqualStrings("https://www.example.com", entry.value);
        }
        try std.testing.expectEqual(4, table.len);

        encoded = try std.fmt.hexToBytes(
            &buffer,
            // https://httpwg.org/specs/rfc7541.html#n-second-response_2
            // Contains huffman encoded data
            "4883640effc1c0bf",
        );
        r = .fixed(encoded);

        {
            const entry = try Decoder.decodeField(&table, &r, gpa);
            defer gpa.free(entry.name);
            defer gpa.free(entry.value);

            try std.testing.expectEqualStrings(":status", entry.name);
            try std.testing.expectEqualStrings("307", entry.value);
        }
        try std.testing.expectEqual(4, table.len);
    }
}

test "HPACK encodeField" {
    const Encoder = HPACK.Encoder;
    const gpa = std.testing.allocator;

    const table_buffer = try gpa.alloc(u8, 256);
    defer gpa.free(table_buffer);

    var table: HPACK.Table = .init(table_buffer);

    {
        // static index 2 encoded as an indexed field
        // https://httpwg.org/specs/rfc7541.html#n-indexed-header-field
        const encoded = [_]u8{0x82};

        var aw: Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();

        try Encoder.encodeField(
            &table,
            gpa,
            &aw.writer,
            .{
                .name = ":method",
                .value = "GET",
            },
            .{},
        );

        try std.testing.expectEqualSlices(u8, &encoded, aw.written());
        try std.testing.expectEqual(0, table.len);
    }
}
