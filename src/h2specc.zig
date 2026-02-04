const std = @import("std");
const Io = std.Io;
const Uri = std.Uri;
const net = Io.net;
const log = std.log;
const http = std.http;
const process = std.process;
const assert = std.debug.assert;

const h2z = @import("h2z.zig");
const Frame = h2z.Frame;
const Client = h2z.Client;

pub fn main(init: process.Init) !void {
    var args_it = try init.minimal.args.iterateAllocator(init.gpa);
    assert(args_it.skip());
    defer args_it.deinit();

    const url = args_it.next().?;
    const uri = try Uri.parse(url);
    const threads = if (args_it.next()) |arg|
        try std.fmt.parseInt(usize, arg, 10)
    else
        1;
    const request_count = if (args_it.next()) |arg|
        try std.fmt.parseInt(usize, arg, 10)
    else
        1;

    var client: Client = .{ .io = init.io, .allocator = init.gpa };
    defer client.deinit();

    var future_list: std.ArrayList(Io.Future(DoRequestResult)) = .empty;
    defer future_list.deinit(init.gpa);
    defer for (future_list.items) |*future|
        future.cancel(init.io) catch {};

    for (0..threads) |_| {
        try future_list.append(
            init.gpa,
            try init.io.concurrent(doRequest, .{ init, &client, uri, request_count }),
        );
    }

    var result_list: std.ArrayList(DoRequestResult) = .empty;
    defer result_list.deinit(init.gpa);

    for (future_list.items) |*future| {
        try result_list.append(init.gpa, future.await(init.io));
    }
    for (result_list.items) |result| try result;
}

const DoRequestResult = @typeInfo(@TypeOf(doRequest)).@"fn".return_type.?;
fn doRequest(init: process.Init, client: *Client, uri: Uri, request_count: usize) !void {
    for (0..request_count) |_| {
        log.debug("connecting to {f}", .{uri});
        var request = try client.request(.GET, uri, .{
            .headers = &.{
                .{
                    .name = "x-my-header",
                    .value = "my-value",
                },
            },
        });

        var authority_buffer: [256]u8 = undefined;
        try request.sendBodiless(&authority_buffer);
        defer request.deinit();

        var future = try init.io.concurrent(readResponse, .{&request});
        try future.await(init.io);
    }
}

fn readResponse(request: *h2z.Client.Request) !void {
    var response = try request.receiveHead();
    defer response.deinit();

    var buffer: [16 * 1024]u8 = undefined;
    var reader = response.reader(&buffer);
    const len = try reader.interface.discardRemaining();
    log.debug("uri={f} status={} len={} headers={any}", .{ request.uri, response.status, len, response.headers });
}
