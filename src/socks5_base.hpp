#ifndef SOCKS5_BASE_HPP
#define SOCKS5_BASE_HPP

#include "utils.hpp"

namespace socks5 {
static constexpr std::size_t version                 = 0x05;
static constexpr std::size_t auth_type               = 0x00;
static constexpr std::size_t command_type            = 0x03;
static constexpr std::size_t address_size            = 4;
static constexpr std::size_t max_proxy_stream_number = 8;

enum class handshake_packet_type_enum : std::size_t {
    client_greeting    = 3,
    server_choice      = 2,
    client_con_request = address_size + 6,
    server_response    = address_size + 6
};

template<handshake_packet_type_enum type>
struct [[gnu::packed]] handshake_packet_type {
    friend class protocol;

public:
    handshake_packet_type() = default;

public:
    decltype(auto) get_buffer() noexcept { return (buffer); }

private:
    template<handshake_packet_type_enum _type,
             handshake_packet_type_enum... expected_type>
    static constexpr auto defining_value =
        (((_type == expected_type) || ...) && _type == type);

public:
    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::client_greeting>
    static inline handshake_packet_type make() {
        return handshake_packet_type{version, 1, auth_type};
    }
    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::server_choice>
    static inline handshake_packet_type make() {
        return handshake_packet_type{version, auth_type};
    }
    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::client_con_request>
    static inline handshake_packet_type
        make(noheap::buffer_bytes_type<address_size, noheap::rbyte> dest_address,
             std::uint16_t                                          port) {
        return handshake_packet_type{version, command_type, 0, dest_address, port};
    }
    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::server_response>
    static inline handshake_packet_type
        make(noheap::rbyte                                          status,
             noheap::buffer_bytes_type<address_size, noheap::rbyte> bnd_address,
             std::uint16_t                                          port) {
        return handshake_packet_type{version, status, 0, bnd_address, port};
    }

    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::client_greeting,
                                handshake_packet_type_enum::server_choice,
                                handshake_packet_type_enum::client_con_request,
                                handshake_packet_type_enum::server_response>
    static inline bool has_valid_version(handshake_packet_type packet) {
        return packet[0] == version;
    }
    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::client_greeting,
                                handshake_packet_type_enum::server_choice>
    static inline bool has_compatible_auth_type(handshake_packet_type packet) {
        if constexpr (type == handshake_packet_type_enum::client_greeting)
            return packet[2] == auth_type;
        else
            return packet[1] == auth_type;
    }
    template<handshake_packet_type_enum _type = type>
        requires defining_value<_type, handshake_packet_type_enum::server_response>
    static inline noheap::rbyte get_status(handshake_packet_type packet) {
		return packet[1];
	}

    static inline std::size_t size() noexcept { return static_cast<std::size_t>(type); }

private:
    noheap::buffer_bytes_type<static_cast<std::size_t>(type), noheap::rbyte> buffer;
};

class proxy_error : noheap::runtime_error {
public:
    using runtime_error::runtime_error;
};

} // namespace socks5

#endif
