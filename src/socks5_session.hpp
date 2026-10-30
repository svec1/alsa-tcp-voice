#ifndef SOCKS5_SESSION_HPP
#define SOCKS5_SESSION_HPP

#include "protocol_utils.hpp"
#include "socks5_base.hpp"
#include <boost/asio.hpp>

namespace socks5 {

using namespace boost;

class session_handler {
public:
    session_handler(asio::io_context &_io);

public:
    inline void listen();

    static inline asio::ip::tcp::socket
        connect(asio::io_context &io, const protocol_utils::address::buffer_type &address,
                protocol_utils::address::port_type port);

private:
    asio::io_context &io;
    noheap::monotonic_placement_new_array<asio::ip::tcp::socket, max_proxy_stream_number>
        sockets;
};
} // namespace socks5

boost::asio::ip::tcp::socket
    socks5::session_handler::connect(asio::io_context                           &io,
                                     const protocol_utils::address::buffer_type &address,
                                     protocol_utils::address::port_type          port) {
    const auto buffer_address_v4 = noheap::represent_buffer_bytes<noheap::rbyte>(
        noheap::clip_buffer_bytes<4, 0>(address));
    asio::ip::tcp::socket proxy_socket(io);
    proxy_socket.connect(
        asio::ip::tcp::endpoint(protocol_utils::address::get_address_object(
                                    address, protocol_utils::address::ipv::v4),
                                (port << 8) | (port >> 8)));

    proxy_socket.send(asio::const_buffer(
        handshake_packet_type<handshake_packet_type_enum::client_greeting>::make()
            .get_buffer()
            .data(),
        handshake_packet_type<handshake_packet_type_enum::client_greeting>::size()));

    {
        handshake_packet_type<handshake_packet_type_enum::server_choice> server_choice;
        proxy_socket.receive(asio::mutable_buffer(server_choice.get_buffer().data(),
                                                  server_choice.size()));
        if (!handshake_packet_type<handshake_packet_type_enum::server_choice>::
                has_valid_version(server_choice))
            throw proxy_error("Invalid socks version.");
        if (!handshake_packet_type<handshake_packet_type_enum::server_choice>::
                has_compatible_auth_type(server_choice))
            throw proxy_error("Invalid auth type.");
    }

    proxy_socket.send(asio::const_buffer(
        handshake_packet_type<handshake_packet_type_enum::client_con_request>::make(
            buffer_address_v4, port)
            .get_buffer()
            .data(),
        handshake_packet_type<handshake_packet_type_enum::client_con_request>::size()));
    {
        handshake_packet_type<handshake_packet_type_enum::server_response>
            server_response;
        proxy_socket.receive(asio::mutable_buffer(server_response.get_buffer().data(),
                                                  server_response.size()));
        if (!handshake_packet_type<handshake_packet_type_enum::server_response>::
                has_valid_version(server_response))
            throw proxy_error("Invalid socks version.");
        switch (handshake_packet_type<handshake_packet_type_enum::server_response>::
                    get_status(server_response)) {
            case noheap::rbyte(0x01):
                throw proxy_error("General failure.");
            case noheap::rbyte(0x02):
                throw proxy_error("Connection not allowed by ruleset.");
            case noheap::rbyte(0x03):
                throw proxy_error("Network unreachable.");
            case noheap::rbyte(0x04):
                throw proxy_error("Host unreachable.");
            case noheap::rbyte(0x05):
                throw proxy_error("Connection refused by destination host.");
            case noheap::rbyte(0x00):
            default:
        }
    }
    return proxy_socket;
}
#endif
