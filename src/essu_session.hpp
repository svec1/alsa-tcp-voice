#ifndef ESSU_SESSION_HPP
#define ESSU_SESSION_HPP

#include <shared_mutex>

#include "essu_protocol.hpp"

namespace essu {
using namespace boost;

struct session_info_type_extended : public session_info_type {
public:
    session_info_type_extended(
        protocol_utils::native_endpoint _remote_endpoint, noise::noise_role _role,
        noise::buffer_prologue_extention_type _ext,
        const noise_handshake_context::noise_context_type::buffer_key_type
                                                &_remote_public_key,
        const noise::buffer_pre_shared_key_type &_pre_shared_key,
        const noise_handshake_context::noise_context_type::keypair_type
            &_local_keypair) noexcept
        : session_info_type(_remote_endpoint, _role, _ext, _remote_public_key,
                            _pre_shared_key, _local_keypair) {
        update_last_received_ms();
    }
    session_info_type_extended(session_info_type_extended &&) noexcept = default;

public:
    decltype(auto) get_remote_endpoint_address() const {
        decltype(auto) remote_endpoint = this->get_remote_endpoint();
        return protocol_utils::address::bytes_address_to_string(remote_endpoint.address,
                                                                remote_endpoint.v);
    }
    std::size_t get_last_received_ms() const noexcept { return last_received_ms; }
    void        update_last_received_ms() noexcept { last_received_ms = get_now_ms(); }

private:
    std::size_t last_received_ms;
};

class session_handler final : public protocol_utils::action<packet_type> {
    static constexpr std::size_t buffer_packets_size = 128;

public:
    using buffer_session_s_type =
        noheap::monotonic_placement_new_array<session_info_type_extended,
                                              max_session_number>;

    struct packet_type_extended : public packet_type {
        std::uint16_t session_info_id;
    };

public:
    inline session_handler(const log_handler &handler, const config_type &_config)
        : log(handler.create_proxy({"ESSU_HANDLER"})), config(_config) {}

public:
    inline void          add_endpoint_info(const endpoint_info_type &endpoint_info);
    inline std::uint16_t register_new_session(const endpoint_info_type &endpoint_info);
    inline void          delete_registered_session(std::uint16_t session_info_id);
    inline noheap::buffer_type<std::uint16_t, max_session_number>
                get_registered_session_s() const;
    inline bool is_established(std::uint16_t session_info_id) const;

    inline void                 push_packet(packet_type_extended &&pckt);
    inline packet_type_extended pop_packet();

    inline bool                  has_received_packets() const;
    inline noheap::runtime_error get_error() const;

public:
    inline void init_packet(packet_type &pckt) override;
    inline void handle_packet(packet_type &&pckt) override;
    inline void set_error(const noheap::runtime_error &_excp) override;
    inline bool is_valid() const override;

private:
    inline void          add_endpoint_info_(const endpoint_info_type &endpoint_info);
    inline std::uint16_t register_new_session_(const endpoint_info_type &endpoint_info);
    inline void
        delete_registered_session_(buffer_session_s_type::const_iterator session_info_it);

    inline void handle_session(session_info_type_extended &session_info);

private:
    log_handler::proxy log;

private:
    mutable std::shared_mutex   m_run;
    std::condition_variable_any cv_io;

    const config_type &config;
    noheap::monotonic_placement_new_array<
        std::reference_wrapper<const endpoint_info_type>, max_session_number>
        buffer_endpoint_info_s;

    buffer_session_s_type registered_session_s;
    noheap::monotonic_array<packet_type_extended, buffer_packets_size> send_buffer;
    noheap::monotonic_array<packet_type, buffer_packets_size>          receive_buffer;
    noheap::runtime_error                                              excp;
};

} // namespace essu

// Adds the passed endpoint config to internal buffer of endpoint configs
void essu::session_handler::add_endpoint_info(const endpoint_info_type &endpoint_info) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);
    add_endpoint_info_(endpoint_info);
}
// Adds a new session based on endpoint_config to internal buffer of registered sessions
std::uint16_t
    essu::session_handler::register_new_session(const endpoint_info_type &endpoint_info) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);
    return register_new_session_(endpoint_info);
}
// Delete the session from registered session buffer
void essu::session_handler::delete_registered_session(std::uint16_t session_info_id) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);
    const auto                        session_info_it = std::find_if(
        registered_session_s.begin(), registered_session_s.end(),
        [session_info_id](const auto &session_info) {
            return session_info.get_constructed_random_uint16() == session_info_id;
        });
    if (session_info_it == registered_session_s.end())
        log.abort("Invalid session info.");
    delete_registered_session_(session_info_it);
}
// Returns a size of registered session buffer
noheap::buffer_type<std::uint16_t, essu::max_session_number>
    essu::session_handler::get_registered_session_s() const {
    decltype(get_registered_session_s()) buffer{};
    for (std::size_t i = 0; i < registered_session_s.size(); ++i)
        buffer[i] = registered_session_s[i].get_constructed_random_uint16();
    return buffer;
}
// Returns true if connection with remote part is established.
bool essu::session_handler::is_established(std::uint16_t session_info_id) const {
    std::shared_lock<decltype(m_run)> m_run_lock(m_run);
    const auto it = std::find_if(registered_session_s.begin(), registered_session_s.end(),
                                 [session_info_id](const auto &session_info) {
                                     return session_info.get_constructed_random_uint16()
                                            == session_info_id;
                                 });
    if (it == registered_session_s.end())
        log.abort("Invalid session info.");
    return it->payload_stream_is_available();
}
// Returns a last error
noheap::runtime_error essu::session_handler::get_error() const {
    std::shared_lock<decltype(m_run)> m_run_lock(m_run);
    return excp;
}
// Pushes packet to internal send buffer of packets
void essu::session_handler::push_packet(packet_type_extended &&pckt) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);

    const auto session_info_it = std::find_if(
        registered_session_s.begin(), registered_session_s.end(),
        [session_info_id = pckt.session_info_id](const auto &session_info) {
            return session_info.get_constructed_random_uint16() == session_info_id;
        });
    if (session_info_it == registered_session_s.end())
        log.abort("Invalid session info.");
    decltype(auto) session_info =
        const_cast<session_info_type_extended &>(*session_info_it);

    // Prepares the packet
    try {
        handle_session(session_info);
        protocol::prepare(session_info, pckt);
    } catch (const base_error &excp) {
        log.error("{}-{}: {}", session_info.get_remote_endpoint_address(),
                  session_info.get_constructed_random_uint16(), excp.what());
        delete_registered_session_(session_info_it);
        return;
    }
    send_buffer.push_back(pckt);

    // Sets current session for possible work
    cv_io.notify_one();
}
// Returns packet from internal receive buffer of packets
essu::session_handler::packet_type_extended essu::session_handler::pop_packet() {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);

    packet_type    pckt            = receive_buffer.pop_front();
    decltype(auto) session_info_it = registered_session_s.begin();
    decltype(auto) remote_endpoint = pckt.get_endpoint();

    try {
        // Finds suitable session by packet
        for (; session_info_it < registered_session_s.end(); ++session_info_it) {
            handle_session(*session_info_it);
            if (protocol::try_handle(*session_info_it, pckt)) {
                break;
            }
        }
    } catch (const base_error &excp) {
        log.error("{}-{}: {}", session_info_it->get_remote_endpoint_address(),
                  session_info_it->get_constructed_random_uint16(), excp.what());
        delete_registered_session_(session_info_it);
        return {{}, 0};
    }

    // Registers new session if session is not found
    if (session_info_it == registered_session_s.end()) {
        auto config_it = std::find_if(
            buffer_endpoint_info_s.begin(), buffer_endpoint_info_s.end(),
            [&remote_endpoint](const auto &config) {
                return config.get().endpoint.address == remote_endpoint.address;
            });

        if (config_it == buffer_endpoint_info_s.end())
            return {{}, 0};

        register_new_session_(*config_it);
        session_info_it = registered_session_s.end() - 1;
        handle_session(*session_info_it);
        if (!protocol::try_handle(*session_info_it, pckt)) {
            delete_registered_session_(session_info_it);
            return {{}, 0};
        }
    }

    session_info_it->update_last_received_ms();
    cv_io.notify_one();

    return {pckt, session_info_it->get_constructed_random_uint16()};
}
bool essu::session_handler::has_received_packets() const {
    std::shared_lock<decltype(m_run)> m_run_lock(m_run);
    return receive_buffer.size();
}
bool essu::session_handler::is_valid() const {
    std::shared_lock<decltype(m_run)> m_run_lock(m_run);
    return !excp.is_set();
}

void essu::session_handler::init_packet(packet_type &pckt) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);

    // Waits run-thread
    cv_io.wait(m_run_lock, [this] { return excp.is_set() || this->send_buffer.size(); });
    if (excp.is_set())
        return;

    pckt = send_buffer.pop_front();
}
void essu::session_handler::handle_packet(packet_type &&pckt) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);

    cv_io.wait(m_run_lock, [this] {
        return excp.is_set()
               || this->receive_buffer.size() < this->receive_buffer.buffer_size();
    });
    if (excp.is_set())
        return;

    receive_buffer.push_back(pckt);
}
void essu::session_handler::set_error(const noheap::runtime_error &_excp) {
    std::unique_lock<decltype(m_run)> m_run_lock(m_run);
    excp = _excp;
    cv_io.notify_all();
}

void essu::session_handler::add_endpoint_info_(const endpoint_info_type &endpoint_info) {
    if (buffer_endpoint_info_s.size() == max_session_number)
        log.throw_and_log<noheap::runtime_error>({}, "Failed to add config of endpoint.");

    // Saves passed config of endpoint
    buffer_endpoint_info_s.push_back(
        std::reference_wrapper<const endpoint_info_type>(endpoint_info));
}
std::uint16_t essu::session_handler::register_new_session_(
    const endpoint_info_type &endpoint_config) {
    if (registered_session_s.size() == max_session_number)
        log.throw_and_log<noheap::runtime_error>({}, "Failed to add session.");

    registered_session_s.emplace_back(
        endpoint_config.endpoint, endpoint_config.local_role, config.ext,
        endpoint_config.public_key, config.pre_shared_key, config.keypair);

    decltype(auto) session_info = registered_session_s[registered_session_s.size() - 1];
    log.info("{}-{}: {}", session_info.get_remote_endpoint_address(),
             session_info.get_constructed_random_uint16(), "New session registered.");
    return session_info.get_constructed_random_uint16();
}
void essu::session_handler::delete_registered_session_(
    buffer_session_s_type::const_iterator session_info_it) {
    if (session_info_it == registered_session_s.end())
        log.throw_and_log<noheap::runtime_error>({},
                                                 "Invalid the index of session info.");

    decltype(auto) session_info = *session_info_it;
    log.info("{}-{}: {}", session_info.get_remote_endpoint_address(),
             session_info.get_constructed_random_uint16(), "Session removed.");

    registered_session_s.erase(session_info_it);
}
void essu::session_handler::handle_session(session_info_type_extended &session_info) {
    scope_guard    sc([this] { this->cv_io.notify_all(); });
    std::size_t    now_ms         = get_now_ms();
    decltype(auto) session_status = protocol::get_handshake_status(session_info);

    // Tries to control session and handles possible errors
    if (now_ms - session_info.get_last_received_ms() >= timeout_ms)
        throw session_error("Timeout has been reached.");

    // If status of session is START or STOP:
    if (session_status == session_info_type::handshake_status_enum::START) {
        protocol::start_handshake(session_info);
        log.info("{}-{}: {} Performing handshake...",
                 session_info.get_remote_endpoint_address(),
                 session_info.get_constructed_random_uint16(),
                 std::string_view(
                     noheap::hex_encode(protocol::get_current_state_hash(session_info))));
    } else if (session_status == session_info_type::handshake_status_enum::STOP) {
        protocol::stop_handshake(session_info);
        log.info("{}-{}: {} Handshake completed.",
                 session_info.get_remote_endpoint_address(),
                 session_info.get_constructed_random_uint16(),
                 std::string_view(
                     noheap::hex_encode(protocol::get_current_state_hash(session_info))));
    }
}

#endif
