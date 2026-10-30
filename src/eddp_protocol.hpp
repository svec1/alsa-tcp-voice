#ifndef EDDP_PROTOCOL_HPP
#define EDDP_PROTOCOL_HPP

#include "eddp_base.hpp"

namespace eddp {
struct session_info_type : noncopyable {
    friend class protocol;

protected:
    session_info_type(std::uint64_t _id, std::uint64_t _destination_id,
                      noise::noise_role _role, noise::buffer_prologue_extention_type _ext,
                      const noise_handshake_context::noise_context_type::buffer_key_type
                                                              &_remote_public_key,
                      const noise::buffer_pre_shared_key_type &_pre_shared_key,
                      const noise_handshake_context::noise_context_type::keypair_type
                          &_local_keypair) noexcept
        : id(_id), destination_id(_destination_id),
          handshake_context(_role, _ext, _remote_public_key, _pre_shared_key,
                            _local_keypair) {}
    session_info_type(session_info_type &&) noexcept = default;

public:
    std::uint64_t get_id() const noexcept { return id; }
    std::uint64_t get_destination_id() const noexcept { return destination_id; }

private:
    std::uint64_t id;
    std::uint64_t destination_id;

private:
    noise_handshake_context handshake_context;

    std::uint32_t packet_sent_number_sender{};
    std::uint32_t ack_through_sender{};
    std::uint32_t ack_through_receiver{};
    std::uint64_t bitmap_sender{};
    std::uint64_t bitmap_receiver{};

    noheap::monotonic_array<packet_type, buffer_sent_packet_size> buffer_sent_packet;
};

class protocol final {
    protocol() = delete;

public:
    static inline void prepare(session_info_type &session_info, packet_type &pckt_src,
                               essu::packet_type &pckt_dst);
    static inline bool try_handle(session_info_type          &session_info,
                                  packet_type                &pckt_dst_first,
                                  std::optional<packet_type> &pckt_dst_second_o,
                                  const essu::packet_type    &pckt_src);
    static inline bool needs_to_send(const session_info_type &session_info);
    static inline void start_handshake(session_info_type &session_info);
    static inline void stop_handshake(session_info_type &session_info);
    static inline std::uint64_t
        get_packet_node_id(const essu::packet_type &pckt_src) noexcept;
};
} // namespace eddp
void eddp::protocol::prepare(session_info_type &session_info, packet_type &pckt_src,
                             essu::packet_type &pckt_dst) {
    const auto do_encrypt_packet = [&session_info](auto &pckt) {
        decltype(auto) payload_cipher_state =
            session_info.handshake_context.get_payload_cipher_state();
        decltype(auto) header_cipher_state =
            session_info.handshake_context.get_header_cipher_state_sender();

        // Encrypts payload data
        payload_cipher_state.encrypt_buffer.set(pckt.buffer, payload_data_size);
        try {
            payload_cipher_state.encrypt({reinterpret_cast<noheap::rbyte *>(&pckt.header),
                                          sizeof(pckt_src.header)});
        } catch (const noheap::runtime_error &excp) {
            throw protocol_error("Failed to encrypt packet: {}", excp.what());
        }
        payload_cipher_state.rekey_encrypt();
        // Adds header data obfuscation except a destination_id field
        std::transform(reinterpret_cast<noheap::rbyte *>(&pckt.header)
                           + sizeof(pckt.header.destination_id),
                       reinterpret_cast<noheap::rbyte *>(&pckt.header)
                           + sizeof(pckt.header),
                       session_info.handshake_context
                           .derive_header_obfs_key<sizeof(pckt.header)
                                                   - sizeof(pckt.header.destination_id)>(
                               header_cipher_state)
                           .data(),
                       reinterpret_cast<noheap::rbyte *>(&pckt.header), std::bit_xor{});
    };
    const bool session_handshake_complete =
        (session_info.handshake_context.get_status()
         == noise_handshake_context::status_enum::COMPLETE);

    // Inits packet like handshake message if necessary
    if (session_info.handshake_context.get_action()
        == noise::noise_action::WRITE_MESSAGE) {
        switch (session_info.handshake_context.get_status()) {
            case noise_handshake_context::status_enum::HS1:
                pckt_src.header.type = packet_type::packet_type_enum::session_request;
            case noise_handshake_context::status_enum::HS2:
                pckt_src.header.type = packet_type::packet_type_enum::session_created;
            case noise_handshake_context::status_enum::HS3:
                pckt_src.header.type = packet_type::packet_type_enum::session_confirmed;
            default:
                abort_invalid_state();
        }
        try {
            session_info.handshake_context.init_packet(pckt_src.buffer);
        } catch (const noheap::runtime_error &excp) {
            throw protocol_error("Noise handshake error: {}", excp.what());
        }
    }

    // Sets header's data
    pckt_src.header.destination_id = session_info.destination_id;
    pckt_src.header.number         = session_info.packet_sent_number_sender++;
    pckt_src.header.ack_through    = session_info.ack_through_receiver;
    pckt_src.header.bitmap         = session_info.bitmap_receiver;
    pckt_src.header.acked_flag     = noheap::rbyte(
        session_info.packet_sent_number_sender % (acked_per_packet - 1) == 0);

    // Deletes old packets.
    while (session_info.buffer_sent_packet.size()
           && session_info.buffer_sent_packet[0].header.number
                  <= session_info.ack_through_sender)
        session_info.buffer_sent_packet.pop_front();
    if (session_info.buffer_sent_packet.size() == buffer_sent_packet_size)
        throw protocol_error("The buffer of sent packets is full.");
    session_info.buffer_sent_packet.push_back(pckt_src);

    if (session_handshake_complete)
        do_encrypt_packet(pckt_src);

    // Encapsulates eddp packet to payload of essu packet.
    pckt_dst = {};
    pckt_dst->units[0].encapsulate_buffer_data(noheap::to_bytes<noheap::rbyte>(pckt_src));
    pckt_dst->units[0].set_type(essu::unit_type::unit_type_enum::data);

    if (session_handshake_complete) {
        for (std::size_t i = 0; i < sizeof(session_info.bitmap_sender) * 8; ++i) {
            if (!(session_info.bitmap_sender
                  >> (sizeof(session_info.bitmap_sender) * 8 - i - 1))) {
                const auto it = std::find_if(
                    session_info.buffer_sent_packet.begin(),
                    session_info.buffer_sent_packet.end(),
                    [ack_through_sender = session_info.ack_through_sender,
                     i](const auto &packet) {
                        return packet.header.number == ack_through_sender + i;
                    });
                if (it == session_info.buffer_sent_packet.end())
                    throw protocol_error("The sent packet is old.");

                packet_type pckt = *it;
                do_encrypt_packet(pckt);

                session_info.bitmap_sender |= (~(std::uint64_t(-1) >> 1)) >> i;
                pckt_dst->units[1].encapsulate_buffer_data(
                    noheap::to_bytes<noheap::rbyte>(*it));
                pckt_dst->units[1].set_type(essu::unit_type::unit_type_enum::data);
                break;
            }
        }
    }
}
bool eddp::protocol::try_handle(session_info_type          &session_info,
                                packet_type                &pckt_dst_first,
                                std::optional<packet_type> &pckt_dst_second_o,
                                const essu::packet_type    &pckt_src) {
    decltype(auto) payload_cipher_state =
        session_info.handshake_context.get_payload_cipher_state();
    decltype(auto) header_cipher_state =
        session_info.handshake_context.get_header_cipher_state_receiver();
    const bool session_handshake_complete =
        (session_info.handshake_context.get_status()
         == noise_handshake_context::status_enum::COMPLETE);

    if (get_packet_node_id(pckt_src) != session_info.id)
        return false;

    const std::array<std::variant<std::reference_wrapper<packet_type>,
                                  std::reference_wrapper<std::optional<packet_type>>>,
                     2>
        pckt_dst_s = {std::reference_wrapper<packet_type>{pckt_dst_first},
                      pckt_dst_second_o};

    std::size_t i = 0;
    for (decltype(auto) pckt_dst_v : pckt_dst_s) {
        const auto get_pckt_dst = [&] {
            if (std::holds_alternative<
                    std::reference_wrapper<std::optional<packet_type>>>(pckt_dst_v)) {
                decltype(auto) pckt_dst_o =
                    std::get<std::reference_wrapper<std::optional<packet_type>>>(
                        pckt_dst_v)
                        .get();
                pckt_dst_o = std::make_optional(packet_type{});
                return pckt_dst_o.value();
            } else
                return std::get<std::reference_wrapper<packet_type>>(pckt_dst_v).get();
        };

        if (pckt_src->units[i].is_dummy())
            continue;

        decltype(auto) pckt_dst = get_pckt_dst();
        pckt_dst                = std::bit_cast<packet_type>(
            pckt_src->units[i++]
                .decapsulate_buffer_data<noheap::buffer_bytes_type<sizeof(pckt_dst)>>());

        if (session_handshake_complete) {
            // Decrypts payload data
            payload_cipher_state.decrypt_buffer.set(pckt_dst.buffer, payload_data_size);
            try {
                payload_cipher_state.decrypt(
                    {reinterpret_cast<noheap::rbyte *>(&pckt_dst.header),
                     sizeof(pckt_dst.header)});
            } catch (const noheap::runtime_error &excp) {
                throw protocol_error("Failed to decrypt packet: {}", excp.what());
            }
            payload_cipher_state.rekey_decrypt();
            // Deletes header data obfuscation
            std::transform(
                reinterpret_cast<noheap::rbyte *>(&pckt_dst.header)
                    + sizeof(pckt_dst.header.destination_id),
                reinterpret_cast<noheap::rbyte *>(&pckt_dst.header)
                    + sizeof(pckt_dst.header),
                session_info.handshake_context
                    .derive_header_obfs_key<sizeof(pckt_dst.header)
                                            - sizeof(pckt_dst.header.destination_id)>(
                        header_cipher_state)
                    .data(),
                reinterpret_cast<noheap::rbyte *>(&pckt_dst.header), std::bit_xor{});
        }

        {
            const std::size_t diff =
                pckt_dst.header.number - session_info.ack_through_receiver;

            if (diff >= sizeof(pckt_dst.header.bitmap))
                throw protocol_error("The received packet is old.");

            // If current packet has received in order
            if (diff == 1)
                ++session_info.ack_through_receiver;
            else
                session_info.bitmap_receiver |= (~(std::uint64_t(-1) >> 1)) >> diff;
        }

        if (static_cast<bool>(pckt_dst.header.acked_flag)) {
            session_info.bitmap_sender      = pckt_dst.header.bitmap;
            session_info.ack_through_sender = pckt_dst.header.ack_through;
        }

        // Handles the packet like handshake message if necessary
        if (session_info.handshake_context.get_action()
            == noise::noise_action::READ_MESSAGE)
            try {
                session_info.handshake_context.handle_packet(std::move(pckt_dst.buffer));
            } catch (const noheap::runtime_error &excp) {
                throw protocol_error("Noise handshake error: {}", excp.what());
            }
    }

    return true;
}
bool eddp::protocol::needs_to_send(const session_info_type &session_info) {
    return session_info.handshake_context.get_action()
               == noise::noise_action::WRITE_MESSAGE
           || (session_info.bitmap_sender != std::uint64_t(-1)
               && session_info.buffer_sent_packet.size());
}
void eddp::protocol::start_handshake(session_info_type &session_info) {
    try {
        session_info.handshake_context.start();
    } catch (const noheap::runtime_error &excp) {
        throw protocol_error("Noise handshake error: {}", excp.what());
    }
}
void eddp::protocol::stop_handshake(session_info_type &session_info) {
    try {
        session_info.handshake_context.stop();
    } catch (const noheap::runtime_error &excp) {
        throw protocol_error("Noise handshake error: {}", excp.what());
    }
}
std::uint64_t
    eddp::protocol::get_packet_node_id(const essu::packet_type &pckt_src) noexcept {
    return noheap::bytes_to<std::uint64_t>(pckt_src->units[0].get_buffer_data());
}
#endif
