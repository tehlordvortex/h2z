const std = @import("std");
const Io = std.Io;
const process = std.process;
const assert = std.debug.assert;

const huffman_txt = @embedFile("static_huffman_table.txt");
const table_txt = @embedFile("static_hpack_table.txt");

pub fn main(init: process.Init) !void {
    var args_it = try init.minimal.args.iterateAllocator(init.gpa);
    assert(args_it.skip());
    defer args_it.deinit();

    const file_name = args_it.next().?;
    const file = try Io.Dir.cwd().createFile(init.io, file_name, .{});
    defer file.close(init.io);

    const buffer = try init.gpa.alloc(u8, std.heap.pageSize());
    defer init.gpa.free(buffer);

    var w = file.writer(init.io, buffer);

    try w.interface.writeAll(
        \\const std = @import("std");
        \\const enums = std.enums;
        \\const Huffman = @import("h2z.zig").Huffman;
        \\const HPACK = @import("h2z.zig").HPACK;
    );

    try genHuffmanTable(init, &w.interface);
    try genHpackTable(init, &w.interface);

    try w.flush();
}

fn genHuffmanTable(init: process.Init, w: *Io.Writer) !void {
    var line_it = std.mem.splitScalar(u8, huffman_txt, '\n');
    var line_no: usize = 1;
    while (line_no < 5) { // headers stops on line 5
        _ = line_it.next().?;
        line_no += 1;
    }

    // std.EnumArray

    var bits: std.StringHashMap(std.ArrayList(u8)) = .init(init.arena.allocator());

    try w.writeAll(
        \\pub const huffman_entries  = [_]HuffmanEntry{
    );
    while (line_it.next()) |line| {
        const idx = line_no - 5;
        if (idx > 256) break;

        var col_it = std.mem.splitBackwardsScalar(u8, line, ' ');
        const bits_str = std.mem.trim(u8, col_it.next().?, "[]");
        var code_str = col_it.next().?;
        while (std.mem.eql(u8, code_str, "") or std.mem.eql(u8, code_str, "[")) {
            code_str = col_it.next().?;
        }

        const al = al: {
            var get = try bits.getOrPut(bits_str);
            if (!get.found_existing) get.value_ptr.* = .empty;
            break :al get.value_ptr;
        };
        var aw: Io.Writer.Allocating = .fromArrayList(init.arena.allocator(), al);
        const start = aw.written().len;
        defer al.* = aw.toArrayList();

        try aw.writer.writeAll("    .{ .symbol = ");
        if (idx == 256)
            try aw.writer.writeAll(".eos")
        else
            try aw.writer.print(".{{ .byte = {} }}", .{idx});
        try aw.writer.print(
            \\, .bits = {s}, .code = 0x{s} }},
        , .{ bits_str, code_str });
        const entry_line = aw.written()[start..];
        try w.writeAll(entry_line);

        line_no += 1;
    }
    try w.writeAll(
        \\};
    );

    var it = bits.iterator();

    try w.writeAll(
        \\pub const HuffmanEntry = struct {
        \\  symbol: union(enum) { byte: u8, eos: void },
        \\  bits: u5,
        \\  code: u30,
        \\
        \\  pub const Bits = enum (u5) {
    );
    while (it.next()) |entry| {
        try w.print(
            \\      @"{s}" = {s},
        , .{ entry.key_ptr.*, entry.key_ptr.* });
    }
    try w.writeAll(
        \\      _,
        \\  };
        \\};
    );

    it = bits.iterator();
    try w.writeAll(
        \\pub const huffman_table: enums.EnumMap(HuffmanEntry.Bits, []const HuffmanEntry) = .init(.{
    );
    while (it.next()) |entry| {
        try w.print(
            \\  .@"{s}" = &.{{
        , .{entry.key_ptr.*});
        try w.writeAll(entry.value_ptr.items);
        try w.writeAll(
            \\  },
        );
    }

    try w.writeAll(
        \\});
    );
}

fn genHpackTable(init: process.Init, w: *Io.Writer) !void {
    _ = init;

    var line_it = std.mem.splitScalar(u8, table_txt, '\n');
    var line_no: usize = 1;

    try w.writeAll(
        \\pub const hpack_static_table_entries: [61]HPACK.Table.Entry = .{
    );

    {
        while (line_it.next()) |line| {
            if (line_no > 61) break; // ignore trailing newline

            var col_it = std.mem.splitScalar(u8, line, ' ');
            const name = col_it.first();
            const value = col_it.rest();

            try w.print(
                \\   .{{ .name = "{s}", .value = "{s}" }},
            , .{ name, value });
            line_no += 1;
        }
    }

    try w.writeAll(
        \\};
    );
}
