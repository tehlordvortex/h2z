const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;
const assert = std.debug.assert;

pub const TailAllocation = packed struct {
    alloc_len: usize,
    ctx_alloc_len: usize,
    ctx_alignment: Alignment,
    tail_alignment: Alignment,

    const Self = @This();

    pub fn create(comptime T: type, gpa: Allocator, len: usize, alignment: Alignment) Allocator.Error!*Self {
        const ctx_alignment: Alignment = .of(T);
        const ctx_alloc_len = ctx_alignment.forward(@sizeOf(Self) + @sizeOf(T));
        const alloc_len = alignment.forward(ctx_alloc_len + len);
        const self: *Self = @ptrCast(@alignCast(try gpa.alignedAlloc(u8, .of(Self), alloc_len)));
        self.* = .{
            .alloc_len = alloc_len,
            .ctx_alloc_len = ctx_alloc_len,
            .ctx_alignment = ctx_alignment,
            .tail_alignment = alignment,
        };
        return self;
    }

    /// Invalidates any dangling references to self
    pub fn remap(self: *Self, gpa: Allocator, new_len: usize) Allocator.Error!*Self {
        const alignment: Alignment = .of(Self);
        const base: [*]align(alignment.toByteUnits()) u8 = @ptrCast(self);
        const new_alloc_len = self.tail_alignment.forward(self.ctx_alloc_len + new_len);

        if (gpa.remap(base[0..self.alloc_len], new_alloc_len)) |new_mem| {
            var new_self: *Self = @ptrCast(@alignCast(new_mem));
            new_self.alloc_len = new_alloc_len;
            return new_self;
        }

        var new_self: *Self = @ptrCast(@alignCast(try gpa.alignedAlloc(u8, alignment, new_alloc_len)));
        new_self.* = self.*;
        new_self.alloc_len = new_alloc_len;

        const tail_buffer = self.tail();
        const len = if (tail_buffer.len > new_len) new_len else tail_buffer.len;
        @memcpy(new_self.ctx(), self.ctx());
        @memcpy(new_self.tailPointer()[0..len], tail_buffer[0..len]);

        self.destroy(gpa);
        return new_self;
    }

    /// ptr must point to a type T allocated with create
    pub fn get(ptr: anytype) *Self {
        const alignment: Alignment = .of(Self);
        const ptr_base: [*]u8 = @ptrCast(ptr);
        const self_offset = @intFromPtr(ptr_base) - alignment.backward(@intFromPtr(ptr_base) - @sizeOf(Self));
        return @ptrCast(@alignCast(ptr_base - self_offset));
    }

    /// ptr must point to the memory behind T, which must be allocated with create
    pub fn getTail(comptime T: type, ptr: anytype) *Self {
        const alignment: Alignment = .of(Self);
        const ctx_alignment: Alignment = .of(T);
        const ctx_alloc_len = ctx_alignment.forward(@sizeOf(Self) + @sizeOf(T));
        const ptr_base: [*]u8 = @ptrCast(ptr);
        const self_offset = @intFromPtr(ptr_base) - alignment.backward(@intFromPtr(ptr_base) - ctx_alloc_len);
        return @ptrCast(@alignCast(ptr_base - self_offset));
    }

    pub fn destroy(self: *Self, gpa: Allocator) void {
        const alignment: Alignment = .of(Self);
        const base: [*]align(alignment.toByteUnits()) u8 = @ptrCast(self);
        gpa.free(base[0..self.alloc_len]);
    }

    pub fn ctxPointer(self: *Self) [*]u8 {
        const base: [*]u8 = @ptrCast(self);
        const ctx_offset = self.ctx_alignment.forward(@intFromPtr(self) + @sizeOf(Self)) - @intFromPtr(self);
        return base + ctx_offset;
    }

    pub fn ctx(self: *Self) []u8 {
        const ctx_len = self.ctx_alloc_len - @sizeOf(Self);
        return self.ctxPointer()[0..ctx_len];
    }

    pub fn tailPointer(self: *Self) [*]u8 {
        const base: [*]u8 = @ptrCast(self);
        const tail_offset = self.tail_alignment.forward(@intFromPtr(self) + self.ctx_alloc_len) - @intFromPtr(self);
        return base + tail_offset;
    }

    pub fn tail(self: *Self) []u8 {
        const tail_len = self.alloc_len - self.ctx_alloc_len;
        return self.tailPointer()[0..tail_len];
    }
};

pub const Pipe = struct {
    type_erased: Io.TypeErasedQueue,

    pub const unbuffered: Pipe = .{ .type_erased = .init(&.{}) };

    pub const Reader = struct {
        io: Io,
        pipe: *Pipe,
        err: ?Io.Cancelable = null,
        interface: Io.Reader,

        pub fn stream(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));

            var byte_buffer: [1]u8 = undefined;
            // writableSliceGreedy will loop forever if the writer has a zero
            // length buffer (TODO: is this intentional behaviour?)
            const w_buffered = io_w.buffer.len > 0;
            const writable_slice: []u8 = if (w_buffered) try io_w.writableSliceGreedy(1) else &.{};
            const limited = limit.slice(if (w_buffered) writable_slice else &byte_buffer);
            const bytes_read = r.pipe.type_erased.get(r.io, limited, if (w_buffered) 1 else 0) catch |err| switch (err) {
                error.Closed => return error.EndOfStream,
                error.Canceled => {
                    r.err = error.Canceled;
                    return error.ReadFailed;
                },
            };
            if (bytes_read == 0) return 0;

            if (w_buffered)
                io_w.advance(bytes_read)
            else {
                assert(bytes_read == 1);
                io_w.writeAll(&byte_buffer) catch |err| {
                    // if we fail to forward the data, we can't just drop it,
                    // so we close the pipe on our way out.
                    r.pipe.close(r.io);
                    return err;
                };
            }

            return bytes_read;
        }
    };

    pub const Writer = struct {
        io: Io,
        pipe: *Pipe,
        err: ?Error = null,
        interface: Io.Writer,

        pub const Error = Io.QueueClosedError || Io.Cancelable;

        pub fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w));

            {
                const buffer = io_w.buffered();
                const written = try w.writeBytes(buffer);
                const remaining = io_w.end - written;
                io_w.end -= written;
                @memmove(io_w.buffer[0..remaining], io_w.buffer[written..][0..remaining]);

                if (written < buffer.len) return 0;
            }

            var bytes_written: usize = 0;
            for (data[0 .. data.len - 1]) |buffer| {
                const written = try w.writeBytes(buffer);
                bytes_written += written;
                if (written < buffer.len) return bytes_written;
            }
            for (0..splat) |_| {
                const buffer = data[data.len - 1];
                const written = try w.writeBytes(buffer);
                bytes_written += written;
                if (written < buffer.len) return bytes_written;
            }
            return bytes_written;
        }

        fn writeBytes(w: *Writer, buffer: []const u8) !usize {
            if (buffer.len == 0) return 0;

            const written = w.pipe.type_erased.put(w.io, buffer, 1) catch |err| {
                w.err = err;
                return error.WriteFailed;
            };
            return written;
        }
    };

    pub fn buffered(buffer: []u8) Pipe {
        return .{ .type_erased = .init(buffer) };
    }

    pub fn close(self: *Pipe, io: Io) void {
        self.type_erased.close(io);
    }

    pub fn reader(self: *Pipe, io: Io, buffer: []u8) Reader {
        return .{
            .io = io,
            .pipe = self,
            .interface = .{
                .buffer = buffer,
                .end = 0,
                .seek = 0,
                .vtable = &.{
                    .stream = Reader.stream,
                },
            },
        };
    }

    pub fn writer(self: *Pipe, io: Io, buffer: []u8) Writer {
        return .{
            .io = io,
            .pipe = self,
            .interface = .{
                .buffer = buffer,
                .end = 0,
                .vtable = &.{
                    .drain = Writer.drain,
                },
            },
        };
    }
};

test TailAllocation {
    const gpa = std.testing.allocator;
    const tail_alloc = try TailAllocation.create(usize, gpa, 16 * @sizeOf(usize), .of(usize));
    defer tail_alloc.destroy(gpa);
    {
        const tail: []usize = @ptrCast(@alignCast(tail_alloc.tail()));
        try std.testing.expectEqual(16, tail.len);
    }
}

test Pipe {
    const io = std.testing.io;
    std.testing.log_level = .debug;

    const Test = struct {
        fn readFrom(pipe: *Pipe, buffer: []u8) !void {
            var reader = pipe.reader(io, buffer);
            while (try reader.interface.takeDelimiter('\n')) |line| {
                try std.testing.expectEqualStrings("test", line);
            }
        }
    };

    {
        var unbuffered: Pipe = .unbuffered;
        var buffer: [16]u8 = undefined;
        var read_future = try io.concurrent(Test.readFrom, .{ &unbuffered, &buffer });
        defer read_future.cancel(io) catch unreachable;

        var writer = unbuffered.writer(io, &.{});
        try writer.interface.writeAll("test\n");
        try writer.interface.flush();

        unbuffered.close(io);
    }

    {
        var pipe_buffer: [3]u8 = undefined;
        var buffered: Pipe = .buffered(&pipe_buffer);
        var buffer: [16]u8 = undefined;
        var read_future = try io.concurrent(Test.readFrom, .{ &buffered, &buffer });
        defer read_future.cancel(io) catch unreachable;

        var writer = buffered.writer(io, &.{});
        try writer.interface.writeAll("test\n");
        try writer.interface.flush();

        buffered.close(io);
    }
}
