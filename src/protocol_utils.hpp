#ifndef PROTOCOL_UTILS_HPP
#define PROTOCOL_UTILS_HPP

#include <bitset>
#include <boost/asio/ip/address.hpp>

#include "utils.hpp"

namespace protocol_utils {

using namespace boost;

template<typename T>
struct packet_native_type;
template<typename T>
concept Packet_native_t =
    std::same_as<T, packet_native_type<typename T::extention_data_type>>;
template<Packet_native_t TPacket>
class action;
template<typename T>
concept Derived_from_action = std::derived_from<T, action<typename T::packet_type>>;
template<Derived_from_action T>
using base_action_type = action<typename T::packet_type>;

template<Packet_native_t TPacket>
class action : noncopyable, nonmoveable {
public:
    using packet_type = TPacket;

public:
    action() = default;

public:
    virtual void init_packet(packet_type &)               = 0;
    virtual void handle_packet(packet_type &&)            = 0;
    virtual void set_error(const noheap::runtime_error &) = 0;
    virtual bool is_valid() const                         = 0;
};

namespace address {
    constexpr std::size_t max_buffer_size =
        noheap::buffer_size<asio::ip::address_v6::bytes_type>;

    using buffer_type        = noheap::buffer_type<noheap::ubyte, max_buffer_size>;
    using buffer_string_type = noheap::buffer_chars_type<39>;
    using port_type          = std::uint16_t;
    using asio_type          = asio::ip::address;

    enum class ipv {
        v4 = 0,
        v6,
        v4v6, // Dual mode for only starting udp_stream
    };
    inline buffer_type        get_address_bytes(asio_type addr);
    inline asio_type          get_address_object(buffer_type addr, ipv v);
    inline buffer_string_type bytes_address_to_string(buffer_type address, ipv v);
    inline buffer_type        string_address_to_bytes(std::string_view address, ipv v);
} // namespace address

struct native_endpoint {
    bool operator==(const native_endpoint &other) const noexcept {
        return v == other.v && address == other.address && port == other.port;
    }

public:
    address::ipv         v;
    address::buffer_type address;
    address::port_type   port;
};

template<typename T>
struct packet_native_type {
public:
    using extention_data_type = T;
    using represent_type      = noheap::rbyte;

public:
    packet_native_type() = default;

public:
    packet_native_type(const packet_native_type &packet) noexcept { *this = packet; }
    packet_native_type(packet_native_type &&packet) noexcept {
        *this = std::move(packet);
    }
    packet_native_type &operator=(const packet_native_type &packet) noexcept {
        this->_extention_data = packet._extention_data;
        this->endpoint        = packet.endpoint;
        return *this;
    }
    packet_native_type &operator=(packet_native_type &&packet) noexcept {
        this->_extention_data = std::move(packet._extention_data);
        this->endpoint        = std::move(packet.endpoint);
        return *this;
    }

public:
    template<typename _T>
    decltype(auto) operator->(this _T &&_this) noexcept {
        return &_this._extention_data;
    }

    void set_endpoint(const native_endpoint &_endpoint) noexcept { endpoint = _endpoint; }
    const native_endpoint &get_endpoint() const noexcept { return endpoint; }

public:
    static constexpr std::size_t size() noexcept { return sizeof(extention_data_type); }

public:
    template<typename TSelf>
    decltype(auto) data(this TSelf &&self) noexcept {
        if constexpr (std::is_const_v<std::remove_reference_t<TSelf>>)
            return reinterpret_cast<const represent_type *>(&self._extention_data);
        else
            return reinterpret_cast<represent_type *>(&self._extention_data);
    }

private:
    extention_data_type _extention_data;
    native_endpoint     endpoint;
};
} // namespace protocol_utils
protocol_utils::address::buffer_type
    protocol_utils::address::get_address_bytes(address::asio_type addr) {
    if (addr.is_v4())
        return noheap::to_new_buffer<buffer_type>(addr.to_v4().to_bytes());
    else
        return noheap::to_new_buffer<buffer_type>(addr.to_v6().to_bytes());
}
protocol_utils::address::asio_type
    protocol_utils::address::get_address_object(buffer_type addr, ipv v) {
    if (v == ipv::v4)
        return asio::ip::address(asio::ip::address_v4(
            noheap::to_new_buffer<decltype(asio::ip::address{}.to_v4().to_bytes())>(
                addr)));
    else
        return asio::ip::address(asio::ip::address_v6(
            noheap::to_new_buffer<decltype(asio::ip::address{}.to_v6().to_bytes())>(
                addr)));
}
protocol_utils::address::buffer_string_type
    protocol_utils::address::bytes_address_to_string(buffer_type address, ipv v) {
    decltype(bytes_address_to_string(address, v)) buffer_tmp{};
    switch (v) {
        case ipv::v4: {
            std::format_to_n(buffer_tmp.begin(), buffer_tmp.size(), "{:d}.{:d}.{:d}.{:d}",
                             address[0], address[1], address[2], address[3]);
            break;
        }
        case ipv::v6: {
            auto it = buffer_tmp.begin();
            for (std::size_t i = 0; i < address.size(); i += 2) {
                it = std::format_to_n(
                         it, buffer_tmp.size(), "{:x}",
                         *reinterpret_cast<std::uint16_t *>(address.begin() + i))
                         .out;
                if (i != address.size() - 1)
                    it = std::format_to_n(it, buffer_tmp.size(), ":").out;
            }
            break;
        }
        default:
            throw noheap::runtime_error("Invalid value of IP version.");
    }
    return buffer_tmp;
}

protocol_utils::address::buffer_type
    protocol_utils::address::string_address_to_bytes(std::string_view address, ipv v) {
    try {
        decltype(string_address_to_bytes(address, v)) buffer_tmp{};

        switch (v) {
            case ipv::v4: {
                std::size_t i = 0, pos = 0, pos_curr;
                while ((pos_curr = address.find_first_of(".", pos)) != address.npos
                       || pos < address.size()) {
                    if (pos_curr == address.npos && pos < address.size()) {
                        if (i != 3)
                            throw noheap::runtime_error();
                        pos_curr = address.size() - 1;
                    }

                    auto ip_block_string = address.substr(pos, pos_curr);
                    buffer_tmp[i++]      = std::stoll(ip_block_string.data(), nullptr);
                    pos                  = pos_curr + 1;
                }

                if (i != 4)
                    throw;
                break;
            }
            case ipv::v6: {
                std::size_t i = 0, pos = 0, pos_curr;
                while ((pos_curr = address.find_first_of(":", pos)) != address.npos
                       || pos < address.size()) {
                    if (pos_curr == address.npos && pos < address.size()) {
                        if (i != 7)
                            throw noheap::runtime_error();
                        pos_curr = address.size() - 1;
                    }

                    auto ip_block_string = address.substr(pos, pos_curr);

                    noheap::buffer_chars_type<4> ip_block_buffer_tmp{};
                    noheap::buffer_bytes_type<2> ip_block_buffer_tmp_bytes;
                    std::copy(ip_block_string.begin(), ip_block_string.end(),
                              ip_block_buffer_tmp.begin());
                    ip_block_buffer_tmp_bytes =
                        noheap::bytes_to<decltype(ip_block_buffer_tmp_bytes)>(
                            noheap::hex_decode(ip_block_buffer_tmp));
                    buffer_tmp[i]     = ip_block_buffer_tmp_bytes[0];
                    buffer_tmp[i + 1] = ip_block_buffer_tmp_bytes[1];

                    pos = pos_curr;
                    i += 2;
                }
                if (i != 8)
                    throw;
                break;
            }
            default:
                throw;
        }
        return buffer_tmp;
    } catch (...) {
        throw noheap::runtime_error("Invalid string address.");
    }
}
#endif
