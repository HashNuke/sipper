defmodule Sipper.Transport.UDP do
  @moduledoc """
  UDP response routing helpers.

  RFC 3261 sections 18.2.1-18.2.2 and RFC 3581 section 4 decide where a
  response goes and which Via parameters record the observed source:

    * an empty request `rport` asks for the observed source port;
    * `received` is added when the source IP differs from the sent-by host;
    * a response goes to `received` and `rport` when both are present;
    * otherwise it goes to the observed source IP and the sent-by port, because
      a differing sent-by host is not reachable as an address;
    * the top Via only is rewritten, retaining lower Via rows and values.
  """

  alias Sipper.Message

  @doc """
  Chooses the destination for a response sent to `request` from `source`.

  Returns `{:ok, {ip, port}}` or `{:error, reason}` when the fallback sent-by
  host is not a literal address.
  """
  @spec response_destination(Sipper.Message.t(), {:inet.ip_address(), :inet.port_number()}) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, atom()}
  def response_destination(%Message{} = response, source) do
    case Message.top_via_value(response) do
      nil -> {:error, :missing_via}
      value -> destination_for_via(Message.parse_via(value), source)
    end
  end

  @spec destination_for_via(map() | nil, {:inet.ip_address(), :inet.port_number()}) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, atom()}
  defp destination_for_via(nil, _source), do: {:error, :missing_via}

  defp destination_for_via(via, {source_ip, source_port}) do
    cond do
      via.params["maddr"] != nil -> {:error, :multicast_not_supported}
      via.params["received"] != nil -> destination_from_received(via, source_ip, source_port)
      same_host?(via.host, source_ip) -> literal_or_source(via, source_ip)
      true -> {:ok, {source_ip, via.port}}
    end
  end

  @spec literal_or_source(map(), :inet.ip_address()) :: {:ok, {:inet.ip_address(), integer()}}
  defp literal_or_source(via, source_ip) do
    case parse_ip(via.host) do
      {:ok, ip} -> {:ok, {ip, via.port}}
      _ -> {:ok, {source_ip, via.port}}
    end
  end

  @doc """
  Records the observed source in the top Via when required.

  A request with an empty `rport` gets both `received` and the observed port.
  A request without `rport` gets `received` only when its sent-by host differs
  from the source address. Prefilled values are replaced by observed ones.
  """
  @spec add_received_rport(
          Sipper.Message.t(),
          Sipper.Message.t(),
          :inet.ip_address() | binary(),
          :inet.port_number()
        ) :: Sipper.Message.t()
  def add_received_rport(%Message{} = response, %Message{} = request, source_ip, source_port) do
    request_via = Message.top_via_value(request)

    cond do
      request_via == nil ->
        response

      rport_present?(request_via) ->
        rewrite_response_via(response, source_ip, source_port, true)

      differs_from_source?(request_via, source_ip) or received_present?(request_via) ->
        rewrite_response_via(response, source_ip, source_port, false)

      true ->
        response
    end
  end

  @doc "Rewrites the top Via of the first Via header field only."
  @spec rewrite_response_via(
          Sipper.Message.t(),
          :inet.ip_address() | binary(),
          :inet.port_number(),
          boolean()
        ) :: Sipper.Message.t()
  def rewrite_response_via(response, source_ip, source_port, include_rport?) do
    via = Message.get(response, "Via")

    [top | lower] =
      via
      |> Message.split_unquoted(?,)
      |> Enum.map(&String.trim/1)

    top = rewrite_one_top(top, source_ip, source_port, include_rport?)
    combined = Enum.join([top | lower], ", ")
    Message.put_first(response, "Via", combined)
  end

  @spec rewrite_one_top(binary(), :inet.ip_address() | binary(), :inet.port_number(), boolean()) ::
          binary()
  defp rewrite_one_top(via, source_ip, source_port, include_rport?) do
    [main | params] = Message.split_unquoted(via, ?;)
    source = format_ip(source_ip)

    params =
      Enum.reject(params, fn param ->
        name = param |> String.split("=", parts: 2) |> hd() |> String.trim() |> String.downcase()
        name == "received" or (include_rport? and name == "rport")
      end)

    params = params ++ ["received=" <> source]

    params =
      if include_rport?, do: params ++ ["rport=" <> Integer.to_string(source_port)], else: params

    Enum.join([main | params], ";")
  end

  @spec destination_from_received(map(), :inet.ip_address(), :inet.port_number()) ::
          {:ok, {:inet.ip_address(), integer()}}
  defp destination_from_received(via, source_ip, source_port) do
    received = via.params["received"]
    port = parse_port(via.params["rport"]) || via.port || source_port
    source = format_ip(source_ip)

    case choose_destination(received, port, via.host, via.port, source) do
      {:ok, {host, chosen_port}} ->
        case parse_ip(host) do
          {:ok, ip} -> {:ok, {ip, chosen_port}}
          _ -> {:ok, {source_ip, source_port}}
        end
    end
  end

  @doc "The production rport/received destination decision."
  @spec choose_destination(binary() | nil, integer() | nil, binary(), integer(), binary()) ::
          {:ok, {binary(), integer()}}
  def choose_destination(received, rport, sent_host, sent_port, source_host) do
    cond do
      received != nil and rport != nil -> {:ok, {received, rport}}
      sent_host == source_host -> {:ok, {sent_host, sent_port}}
      true -> {:ok, {source_host, sent_port}}
    end
  end

  @spec rport_present?(binary()) :: boolean()
  defp rport_present?(via) do
    {_main, params} = Message.parameters(via)
    Enum.any?(params, fn {name, _value} -> String.downcase(name) == "rport" end)
  end

  @spec received_present?(binary()) :: boolean()
  defp received_present?(via) do
    {_main, params} = Message.parameters(via)
    Enum.any?(params, fn {name, _value} -> String.downcase(name) == "received" end)
  end

  @spec differs_from_source?(binary(), :inet.ip_address()) :: boolean()
  defp differs_from_source?(via, source_ip) do
    case Message.parse_via(via) do
      nil -> false
      parsed -> not same_host?(parsed.host, source_ip)
    end
  end

  @spec same_host?(binary(), :inet.ip_address()) :: boolean()
  defp same_host?(host, ip) when is_binary(host) do
    case parse_ip(host) do
      {:ok, parsed} -> parsed == ip
      _ -> false
    end
  end

  @spec parse_ip(binary()) :: {:ok, :inet.ip_address()} | {:error, atom()}
  defp parse_ip(text) do
    case :inet.parse_address(String.to_charlist(text)) do
      {:ok, ip} -> {:ok, ip}
      {:error, _} -> {:error, :invalid_ip}
    end
  end

  @spec parse_port(binary() | nil) :: :inet.port_number() | nil
  defp parse_port(nil), do: nil

  defp parse_port(text) do
    case Integer.parse(text) do
      {port, ""} when port in 1..65_535 -> port
      _ -> nil
    end
  end

  @spec format_ip(:inet.ip_address() | binary()) :: binary()
  defp format_ip(ip) when is_tuple(ip), do: ip |> :inet.ntoa() |> to_string()
  defp format_ip(ip) when is_binary(ip), do: ip
end
