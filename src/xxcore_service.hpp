#ifndef XXCORE_SERVICE_HPP
#define XXCORE_SERVICE_HPP

#include <boost/json.hpp>
#include <boost/json/src.hpp>

#include "eddp_session.hpp"
#include "network.hpp"
#include "stream_audio.hpp"

using namespace boost;

struct config_type {
    protocol_utils::address::port_type                                      listen_port;
    bool                                                                    on_ipv6;
    essu::config_type                                                       essu_config;
    eddp::config_type                                                       eddp_config;
    noheap::monotonic_array<eddp::node_info_type, essu::max_session_number> node_info_s;
};

struct json_config {
private:
    static constexpr std::string_view on_ipv6_string     = "on_ipv6";
    static constexpr std::string_view listen_port_string = "listen_port";
    static constexpr std::string_view essu_config_string = "essu_config";
    static constexpr std::string_view eddp_config_string = "eddp_config";
    static constexpr std::string_view incoming_essu_endpoint_string =
        "incoming_essu_endpoint";
    static constexpr std::string_view eddp_nodes_string        = "eddp_nodes";
    static constexpr std::string_view identity_hash_string     = "identity_hash";
    static constexpr std::string_view address_string           = "address";
    static constexpr std::string_view port_string              = "port";
    static constexpr std::string_view role_string              = "role";
    static constexpr std::string_view private_key_string       = "private_key";
    static constexpr std::string_view public_key_string        = "public_key";
    static constexpr std::string_view public_key_sign_string   = "public_key_sign";
    static constexpr std::string_view mldsa_private_key_string = "mldsa_private_key";
    static constexpr std::string_view mldsa_public_key_string  = "mldsa_public_key";
    static constexpr std::string_view pre_shared_key_string    = "pre_shared_key";

public:
    static constexpr std::size_t max_size_config = BOOST_JSON_STACK_BUFFER_SIZE * 512;
    using buffer_config_type = noheap::buffer_type<char, max_size_config>;

public:
    inline json_config(const log_handler &handler);

public:
    inline void set_buffer_config(const buffer_config_type &buffer);
    inline void get_buffer_config(buffer_config_type &buffer);

    inline config_type &get_config();

private:
    template<typename T>
    inline T            get_object_field(const json::object    &value,
                                         const std::string_view field_string);
    inline json::object get_json_object(const json::object    &object,
                                        const std::string_view field_string);

private:
    log_handler::proxy log;

private:
    config_type config{};
};

class xxcore_service {
public:
    static constexpr std::size_t workers_number = essu::max_session_number + 2;

public:
    inline xxcore_service(const log_handler &handler, config_type &config);
    inline void run();

private:
    log_handler::proxy log;

private:
    config_type     &config;
    asio::io_context io;
};

xxcore_service::xxcore_service(const log_handler &handler, config_type &_config)
    : log(handler.create_proxy({"XXCORE"})), config(_config) {
    config.essu_config.ext = essu::noise_handshake_context::get_hash_state().get_hash(
        noheap::to_bytes<noheap::rbyte>(std::to_array(
            {essu::timeout_ms, essu::packet_size, essu::header_data_size,
             essu::batch_units_number, essu::control_unit_number,
             essu::unit_per_rekey_number, essu::batch_window_number,
             essu::skip_batch_window_number, essu::max_batch_handshake_number,
             essu::min_available_batch_number, essu::max_available_batch_number,
             essu::max_available_handshake_number, essu::max_session_number,
             essu::sent_handshake_batch_factor, essu::unit_size, essu::buffer_data_size,
             essu::payload_data_size})));
    if (noheap::trivial_empty<std::decay_t<decltype(config.essu_config.keypair)>>::is(
            config.essu_config.keypair))
        config.essu_config.keypair =
            essu::noise_handshake_context::noise_context_type::generate_keypair();
    if (noheap::trivial_empty<std::decay_t<decltype(config.eddp_config.keypair)>>::is(
            config.eddp_config.keypair))
        config.eddp_config.keypair =
            eddp::noise_handshake_context::noise_context_type::generate_keypair();
    if (noheap::trivial_empty<std::decay_t<decltype(config.eddp_config.mldsa_keypair)>>::
            is(config.eddp_config.mldsa_keypair))
        eddp::mldsa_wrapper::generate_keypair(config.eddp_config.mldsa_keypair);
}

void xxcore_service::run() {
    asio::executor_work_guard<asio::io_context::executor_type> work_guard(
        io.get_executor());

    log.info("ESSU EXT field: {}",
             std::string_view(noheap::hex_encode(config.essu_config.ext)));
    log.info("Start...");
    // For testing: will be deleted
    {
        noheap::buffer_type<future_wrapper<void>, workers_number> workers;
        eddp::session_handler eddp_handler(log.get_handler(), config.essu_config,
                                           config.eddp_config);
        network::udp_stream<eddp::session_handler::action_type> stream(
            eddp_handler.get_protocol_action(), io, config.listen_port);
        scope_guard session_stop([&] {
            stream.close();
            io.stop();
            for (auto &worker : workers)
                worker.get();
            log.info("Stop.");
        });

        for (auto &worker : workers)
            worker = typename std::decay_t<decltype(worker)>{[this] { this->io.run(); }};
        try {
            stream.open(config.on_ipv6 ? protocol_utils::address::ipv::v4v6
                                       : protocol_utils::address::ipv::v4);
        } catch (const network::network_error &excp) {
            log.error("Failed to open udp stream: {}", excp.what());
        }

        eddp_handler.listen();
    }
}
json_config::json_config(const log_handler &handler)
    : log(handler.create_proxy({"JSON_CONFIG"})) {
}
void json_config::set_buffer_config(const buffer_config_type &buffer) {
    noheap::buffer_bytes_type<max_size_config, noheap::ubyte> json_buffer_tmp;

    json::static_resource json_mr(json_buffer_tmp.data(), json_buffer_tmp.size());

    json::value    data          = json::parse(buffer.data(), &json_mr);
    decltype(auto) global_object = data.as_object();

    const auto get_bytes_key = [this](const json::object    &object,
                                      const std::string_view field_name, auto &buffer_key,
                                      bool hex_encoding = true) {
        auto string_key = this->get_object_field<std::string_view>(object, field_name);
        if (string_key.size() >= buffer_key.size() && !hex_encoding)
            log.throw_and_log<noheap::runtime_error>(
                {}, "The key[{}] field has a large size", field_name);

        if (hex_encoding) {
            decltype(noheap::hex_encode(buffer_key)) buffer_key_hex{};
            std::copy(reinterpret_cast<const noheap::rbyte *>(string_key.begin()),
                      reinterpret_cast<const noheap::rbyte *>(string_key.end()),
                      reinterpret_cast<noheap::rbyte *>(buffer_key_hex.begin()));
            buffer_key =
                noheap::to_bytes<noheap::rbyte>(noheap::hex_decode(buffer_key_hex));
        } else
            std::copy(reinterpret_cast<const noheap::rbyte *>(string_key.begin()),
                      reinterpret_cast<const noheap::rbyte *>(string_key.end()),
                      reinterpret_cast<noheap::rbyte *>(buffer_key.begin()));
    };
    const auto get_incoming_essu_endpoint_info =
        [this, &get_bytes_key](const json::object       &object,
                               essu::endpoint_info_type &endpoint_info) {
            decltype(auto) incoming_essu_endpoint_object =
                get_object_field<json::object>(object, incoming_essu_endpoint_string);
            decltype(auto) string_address_to_bytes =
                std::bind(&protocol_utils::address::string_address_to_bytes,
                          get_object_field<std::string_view>(
                              incoming_essu_endpoint_object, address_string),
                          std::placeholders::_1);
            try {
                endpoint_info.endpoint.address =
                    string_address_to_bytes(protocol_utils::address::ipv::v4);
                endpoint_info.endpoint.v = protocol_utils::address::ipv::v4;
            } catch (...) {
                endpoint_info.endpoint.address =
                    string_address_to_bytes(protocol_utils::address::ipv::v6);
                endpoint_info.endpoint.v = protocol_utils::address::ipv::v6;
            }

            endpoint_info.endpoint.port =
                get_object_field<protocol_utils::address::port_type>(
                    incoming_essu_endpoint_object, port_string);
            endpoint_info.local_role =
                noise::get_noise_role(get_object_field<std::string_view>(
                    incoming_essu_endpoint_object, role_string));
            get_bytes_key(incoming_essu_endpoint_object, public_key_string,
                          endpoint_info.public_key);
        };

    config.listen_port =
        get_object_field<std::uint16_t>(global_object, listen_port_string);
    config.on_ipv6 = get_object_field<bool>(global_object, on_ipv6_string);
    // essu config
    {
        decltype(auto) essu_config_object =
            get_object_field<json::object>(global_object, essu_config_string);
        // Gets keypair and psk
        get_bytes_key(essu_config_object, private_key_string,
                      config.essu_config.keypair.priv);
        get_bytes_key(essu_config_object, public_key_string,
                      config.essu_config.keypair.pub);
        get_bytes_key(essu_config_object, pre_shared_key_string,
                      config.essu_config.pre_shared_key, false);
        // Ext setting will be set after
    }
    // eddp config
    {
        decltype(auto) eddp_config_object =
            get_object_field<json::object>(global_object, eddp_config_string);
        // Gets ecdh and mldsa keypair
        get_bytes_key(eddp_config_object, private_key_string,
                      config.eddp_config.keypair.priv);
        get_bytes_key(eddp_config_object, public_key_string,
                      config.eddp_config.keypair.pub);
        get_bytes_key(eddp_config_object, mldsa_private_key_string,
                      config.eddp_config.mldsa_keypair.priv);
        get_bytes_key(eddp_config_object, mldsa_public_key_string,
                      config.eddp_config.mldsa_keypair.pub);
        get_incoming_essu_endpoint_info(eddp_config_object,
                                        config.eddp_config.incoming_essu_endpoint_info);
    }

    // eddp endpoints
    decltype(auto) eddp_endpoints_object =
        get_object_field<json::object>(global_object, eddp_nodes_string);
    for (const auto &field : eddp_endpoints_object) {
        decltype(auto) field_value = field.value();

        if (!field_value.is_object())
            continue;
        decltype(auto)                                 object = field_value.as_object();
        decltype(config_type::node_info_s)::value_type node_info{};

        node_info.identity_hash = noheap::hex_decode(
            noheap::to_buffer<char, sizeof(node_info.identity_hash) * 2>(
                get_object_field<std::string_view>(object, identity_hash_string)));

        if (std::find_if(config.node_info_s.begin(), config.node_info_s.end(),
                         [identity_hash = node_info.identity_hash](const auto &el) {
                             return el.identity_hash == identity_hash;
                         })
            != config.node_info_s.end())
            log.throw_and_log<noheap::runtime_error>(
                {}, "Node[{}] is already exist.",
                noheap::hex_encode(node_info.identity_hash));

        get_bytes_key(object, public_key_string, node_info.public_key);
        get_bytes_key(object, public_key_sign_string, node_info.public_key_sign);
        get_bytes_key(object, mldsa_public_key_string, node_info.mldsa_public_key);
        get_incoming_essu_endpoint_info(object, node_info.incoming_essu_endpoint_info);

        config.node_info_s.push_back(node_info);
    }
}
void json_config::get_buffer_config(buffer_config_type &buffer) {
    noheap::buffer_bytes_type<max_size_config, noheap::ubyte> json_buffer_tmp;

    json::static_resource json_mr(json_buffer_tmp.data(), json_buffer_tmp.size());
    json::serializer      sz(&json_mr);
    json::value           data(&json_mr);
    json::object          global_object(&json_mr);

    buffer = {};

    static constexpr auto make_string = [](auto &&buffer, auto &memory_resource) {
        return json::string(buffer.data(), sizeof(buffer), &memory_resource);
    };
    static constexpr auto make_string_nt = [](auto &&buffer, auto &memory_resource) {
        auto buffer_nt_tmp = noheap::to_null_terminated(buffer);
        return json::string(buffer_nt_tmp.data(), std::strlen(buffer_nt_tmp.data()),
                            &memory_resource);
    };
    const auto get_essu_endpoint_json_pair = [&](const essu::endpoint_info_type
                                                     &endpoint_info) {
        return std::pair{
            incoming_essu_endpoint_string,
            json::object(
                {{address_string,
                  make_string_nt(
                      protocol_utils::address::bytes_address_to_string(
                          endpoint_info.endpoint.address, endpoint_info.endpoint.v),
                      json_mr)},
                 {port_string, endpoint_info.endpoint.port},
                 {role_string,
                  make_string_nt(noise::get_noise_role_string(endpoint_info.local_role),
                                 json_mr)},
                 {public_key_string,
                  make_string(noheap::hex_encode(endpoint_info.public_key), json_mr)}},
                &json_mr)};
    };

    global_object.emplace(listen_port_string, config.listen_port);
    global_object.emplace(on_ipv6_string, config.on_ipv6);
    global_object.emplace(
        essu_config_string,
        json::object(
            {{private_key_string,
              make_string(noheap::hex_encode(config.essu_config.keypair.priv), json_mr)},
             {public_key_string,
              make_string(noheap::hex_encode(config.essu_config.keypair.pub), json_mr)},
             {pre_shared_key_string,
              make_string_nt(noheap::bytes_to<noheap::buffer_chars_type<sizeof(
                                 config.essu_config.pre_shared_key)>>(
                                 config.essu_config.pre_shared_key),
                             json_mr)}},
            &json_mr));
    global_object.emplace(
        eddp_config_string,
        json::object(
            {{private_key_string,
              make_string(noheap::hex_encode(config.eddp_config.keypair.priv), json_mr)},
             {public_key_string,
              make_string(noheap::hex_encode(config.eddp_config.keypair.pub), json_mr)},
             {mldsa_private_key_string,
              make_string(noheap::hex_encode(config.eddp_config.mldsa_keypair.priv),
                          json_mr)},
             {mldsa_public_key_string,
              make_string(noheap::hex_encode(config.eddp_config.mldsa_keypair.pub),
                          json_mr)},
             get_essu_endpoint_json_pair(config.eddp_config.incoming_essu_endpoint_info)},
            &json_mr));

    global_object.emplace(eddp_nodes_string, json::object(&json_mr));

    decltype(auto) eddp_nodes_object = global_object.at(eddp_nodes_string).as_object();
    for (const auto &node_info : config.node_info_s) {
        eddp_nodes_object.emplace(
            std::string_view(noheap::hex_encode(node_info.identity_hash)),
            json::object(
                {{identity_hash_string,
                  make_string(noheap::hex_encode(node_info.identity_hash), json_mr)},
                 {public_key_string,
                  make_string(noheap::hex_encode(node_info.public_key), json_mr)},
                 {public_key_sign_string,
                  make_string(noheap::hex_encode(node_info.public_key_sign), json_mr)},
                 {mldsa_public_key_string,
                  make_string(noheap::hex_encode(node_info.mldsa_public_key), json_mr)},
                 get_essu_endpoint_json_pair(node_info.incoming_essu_endpoint_info)},
                &json_mr));
    }

    data.emplace_object() = global_object;

    sz.reset(&data);
    sz.read(buffer.data(), buffer.size());
}
config_type &json_config::get_config() {
    return config;
}
template<typename T>
T json_config::get_object_field(const json::object    &object,
                                const std::string_view field_string) {
    if (!object.contains(field_string))
        log.throw_and_log<noheap::runtime_error>({}, "Field[{}] does not existed.",
                                                 field_string);
    decltype(auto) field = object.at(field_string);
    if constexpr (std::same_as<T, bool>) {
        if (!field.is_bool())
            log.throw_and_log<noheap::runtime_error>({}, "Field[{}] must be bool.",
                                                     field_string);
        return field.as_bool();
    } else if constexpr (std::is_integral_v<T>) {
        if (!field.is_int64())
            log.throw_and_log<noheap::runtime_error>({}, "Field[{}] must be number.",
                                                     field_string);
        return field.as_int64();
    } else if constexpr (std::same_as<T, std::string_view>) {
        if (!field.is_string())
            log.throw_and_log<noheap::runtime_error>({}, "Field[{}] must be string.",
                                                     field_string);
        return field.as_string();
    } else if constexpr (std::same_as<T, json::object>) {
        if (!field.is_object())
            log.throw_and_log<noheap::runtime_error>({}, "Field[{}] must be object.",
                                                     field_string);
        return field.as_object();
    } else
        static_assert(false, "Invalid T type.");
}

#endif
