#ifndef EDDP_BASE_HPP
#define EDDP_BASE_HPP

#include "essu_base.hpp"
#include "mldsa_native.hpp"

// Protocol description:
// 1. Node can be firewalled and nonfirewalled; Nonfirewalled node can become a trust
// node,
//    Firewalled node can become a pseudo-trust node.
//    Trust node is provider of SFU-session or be STUN/RTUN to other nodes.
//    Pseudo-trust node is RTUN between two trust nodes.
// 2. When a node connects to trust node, the trust node have to create session or attach
// it to the existing one.
// 3. When the tust node creates session, initiator must decide a second trust node that
//    needs be a pseudo-provider - this node will just be a RTUN to provider of session.
//    Initiator must decide a packet distribution - when and which packet will be shipped.
// 4. Payload of a sent packet is encrypted for the endpoint and, in addition, is
// encrypted again between nodes.
namespace eddp {
static constexpr noise::noise_context_config<
    noise::noise_pattern::XK_HFS, noise::dh_type::X25519, noise::dh_type::MLKEM768,
    noise::cipher_type::XCHACHAPOLY, noise::hash_type::SHA3512>
    noise_config;
using noise_handshake_context = noise_handshake_context<noise_config>;

constexpr std::size_t max_session_number      = 4;
constexpr std::size_t max_gateway_number      = 2;
constexpr std::size_t header_data_size        = 26;
constexpr std::size_t buffer_sent_packet_size = 128;
constexpr std::size_t acked_per_packet        = 8;
constexpr std::size_t packet_size             = essu::payload_data_size;
constexpr std::size_t buffer_data_size        = packet_size - header_data_size;
constexpr std::size_t payload_data_size       = buffer_data_size - noise_config.mac_size;

using mldsa_wrapper = mldsa_native::mldsa_native_wrapper<std::to_array("EDDP")>;

struct [[gnu::packed]] packet_type {
    friend class protocol;

public:
    enum class packet_type_enum : std::uint8_t {
        session_request = 0,
        session_created,
        session_confirmed,
        node_resolves,
        node_invalid,
        data
    };

private:
    struct [[gnu::packed]] header_data_type {
        std::uint64_t    destination_id;
        std::uint32_t    number;
        std::uint32_t    ack_through;
        std::uint64_t    bitmap;
        noheap::rbyte    acked_flag;
        packet_type_enum type;
    };
    static_assert(sizeof(header_data_type) == header_data_size, "Invalid header size.");

public:
    template<noheap::Buffer_bytes T>
        requires(noheap::buffer_size<T> <= payload_data_size)
    void encapsulate_buffer_data(T &&_buffer) {
        std::memcpy(buffer.data(), &_buffer, _buffer.size());
    }
    template<noheap::Buffer_bytes T>
        requires(noheap::buffer_size<T> <= payload_data_size)
    T decapsulate_buffer_data() const {
        T _buffer;
        std::memcpy(&_buffer, buffer.data(), _buffer.size());
        return _buffer;
    }

public:
    void           set_type(packet_type_enum type) noexcept { header.type = type; }
    decltype(auto) get_type() const noexcept { return header.type; }
    decltype(auto) get_destination_id() const noexcept { return header.destination_id; }

private:
    header_data_type                                           header;
    noheap::buffer_bytes_type<buffer_data_size, noheap::rbyte> buffer;
};
static_assert(sizeof(packet_type) == packet_size, "Invalid packet size.");

struct [[gnu::packed]] node_info_type {
    inline decltype(auto) get_id() const noexcept {
        return noheap::bytes_to<std::uint64_t>(identity_hash);
    }
    inline void calculate_identity_hash() {
        identity_hash = noise_handshake_context::get_hash_state().get_hash(
            {reinterpret_cast<const noheap::rbyte *>(this) + sizeof(identity_hash),
             sizeof(node_info_type) - sizeof(identity_hash)});
    }

public:
    noise_handshake_context::buffer_config_hash_type             identity_hash;
    noise_handshake_context::noise_context_type::buffer_key_type public_key;
    mldsa_wrapper::buffer_signature_type                         public_key_sign;
    mldsa_wrapper::buffer_public_key                             mldsa_public_key;
    essu::endpoint_info_type incoming_essu_endpoint_info;
};
struct config_type {
    noise_handshake_context::noise_context_type::keypair_type keypair;
    mldsa_wrapper::keypair_type                               mldsa_keypair;
    essu::endpoint_info_type                                  incoming_essu_endpoint_info;
};

struct session_info_type;
struct session_info_type_extended;
class protocol;
class session;
class session_handler;
class session_handler_proxy;

class base_error : public noheap::runtime_error {
protected:
    using runtime_error::runtime_error;
};
class protocol_error : public base_error {
public:
    using base_error::base_error;
};
class session_error : public base_error {
public:
    using base_error::base_error;
};
} // namespace eddp
#endif
