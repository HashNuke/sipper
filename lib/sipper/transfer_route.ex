defmodule Sipper.TransferRoute do
  @moduledoc false
  alias Sipper.{
    Account,
    Address,
    Credential,
    Dialog,
    Gruu,
    Message,
    RegistrationRoute,
    SecureRoute,
    URI
  }

  @derive {Inspect, only: []}
  defstruct [:route, :remote, :local, :target, :dialog, :secure]

  @type t :: %__MODULE__{
          route: RegistrationRoute.t(),
          remote: binary(),
          local: binary(),
          target: binary(),
          dialog: Dialog.t(),
          secure: boolean()
        }

  @spec supported?(Message.t()) :: boolean()
  def supported?(response) do
    Message.get_all(response, "Supported")
    |> Enum.flat_map(&:binary.split(&1, ",", [:global]))
    |> Enum.any?(&(Message.ascii_downcase(Message.trim_ows(&1)) == "tdialog"))
  end

  @spec target?(term()) :: boolean()
  def target?(value) when is_binary(value) and byte_size(value) in 1..2048 do
    with true <- Address.raw_route?(value),
         %URI{} = raw <- URI.parse(value),
         uri = URI.policy_parameters(raw),
         true <- Credential.strict_host?(uri.host) and SecureRoute.valid_parameters?(uri),
         true <- is_nil(uri.port) or uri.port in 1..65_535 do
      Enum.all?(uri.params, fn {name, _} ->
        Message.ascii_downcase(name) not in ["method", "ttl", "replaces"]
      end) and
        Enum.any?([:udp, :tcp, :tls], &SecureRoute.supports_hop?(uri, &1))
    else
      _ -> false
    end
  end

  def target?(_), do: false

  @spec select(Account.t(), Dialog.t(), binary(), pid(), binary()) ::
          {:ok, t()} | {:error, Sipper.Error.kind()}
  def select(state, dialog, local, endpoint, target) do
    routes =
      for {_, binding} <- state.bindings,
          route <- binding.routes,
          route.endpoint == endpoint,
          RegistrationRoute.live?(route),
          do: route

    remote = dialog.remote_target

    with [route] <- routes,
         true <- is_binary(remote) and Gruu.valid?(remote),
         uri = URI.policy_parameters(URI.parse(remote)),
         secure = RegistrationRoute.secure_contact?(route, uri.scheme == "sips"),
         true <- local != nil and local == Gruu.contact(route, secure) do
      cond do
        dialog.secure and (uri.scheme != "sips" or URI.parse(target).scheme != "sips") ->
          {:error, :secure_route_required}

        not trusted?(state, route, uri) ->
          {:error, :refer_denied}

        true ->
          {:ok,
           %__MODULE__{
             route: route,
             remote: remote,
             local: local,
             target: target,
             dialog: dialog,
             secure: secure
           }}
      end
    else
      _ -> {:error, :no_gruu}
    end
  end

  # A renewal may change Service-Route while the endpoint is queued.
  # Select the complete published grant on the original physical flow.
  @spec current(t()) :: t() | nil
  def current(plan) do
    with [{:routes, routes}] <- :ets.lookup(plan.route.identities, :routes),
         %{} = route <- routes[plan.route.physical_guard],
         true <- RegistrationRoute.live?(route) do
      secure = RegistrationRoute.secure_contact?(route, URI.parse(plan.remote).scheme == "sips")
      %{plan | route: route, secure: secure}
    else
      _ -> nil
    end
  rescue
    ArgumentError -> nil
  end

  @spec trusted?(Account.t(), RegistrationRoute.t(), URI.t()) :: boolean()
  defp trusted?(state, route, uri) do
    state.next_hop == route.destination and state.outbound_proxy == nil and
      SecureRoute.supports_hop?(uri, route.transport) and trusted_peer?(state, route, uri)
  end

  @spec trusted_peer?(Account.t(), RegistrationRoute.t(), URI.t()) :: boolean()
  defp trusted_peer?(_, %{transport: :tls} = route, uri) do
    route.socket != nil and route.reference != nil and
      Credential.normalize_host(uri.host) == Credential.normalize_host(route.reference)
  end

  defp trusted_peer?(state, route, uri) do
    {ip, port} = route.destination

    state.bind.profile == :loopback_lab and route.transport == :udp and
      Account.loopback?(ip) and uri.scheme == "sip" and URI.ip(uri) == ip and
      (uri.port || 5060) == port
  end

  # RFC 4538 §4. Tags are relative to the recipient of the REFER.
  @spec headers(t()) :: [Message.header()]
  def headers(plan) do
    d = plan.dialog
    relation = "#{d.call_id};local-tag=#{d.remote_tag};remote-tag=#{d.local_tag}"

    [{"Require", "tdialog"}, {"Refer-To", "<#{plan.target}>"}, {"Target-Dialog", relation}] ++
      RegistrationRoute.initial_headers(plan.route, true, plan.remote)
  end
end
