defmodule Sipper.Ack do
  @moduledoc """
  Construction and replay of the end-to-end ACK for a 2xx INVITE response.

  RFC 3261 section 13.2.2.4 sends the 2xx ACK outside the INVITE transaction:
  it has its own fresh branch, the INVITE CSeq number with the ACK method, the
  dialog route set, and the same credentials as the INVITE. Retransmitted 2xx
  responses replay exactly the cached ACK.
  """

  alias Sipper.{Dialog, Message}

  @type identity :: %{via: binary(), cseq: integer(), branch: binary()}
  @type key :: {binary() | nil, binary() | nil, binary() | nil, integer() | nil}
  @type invite_key :: {binary() | nil, integer() | nil}
  @type index :: %{optional(invite_key()) => %{optional(key()) => true}}
  @type pending :: {:pending, pos_integer()} | nil

  @doc false
  @spec defer?(boolean(), boolean(), binary()) :: boolean()
  def defer?(true, true, ""), do: true
  def defer?(_, _, _), do: false

  @doc false
  @spec fresh_allowed?(boolean(), pending()) :: boolean()
  def fresh_allowed?(true, nil), do: false
  def fresh_allowed?(_, _), do: true

  @doc false
  @spec with_duplicate(pending()) :: pos_integer()
  def with_duplicate(nil), do: 1
  def with_duplicate({:pending, count}), do: count + 1

  # A cached decision may still owe wire writes after a transport error.
  @doc false
  @spec replay_count(Sipper.AckFields.cached(), pending()) :: non_neg_integer()
  def replay_count({_, _}, {:pending, count}), do: count
  def replay_count(_, _), do: 0

  # Only an unanswered exchange still needs application bytes after M.
  @doc false
  @spec outstanding(Sipper.AckFields.cached(), pending()) :: non_neg_integer()
  def outstanding(nil, {:pending, count}), do: count
  def outstanding(_, _), do: 0

  # RFC 3261 §13.2.2.4 and RFC 6026 §7.2. One application exchange per
  # offer, but one ACK per 2xx received, even while the answer is pending.
  @doc false
  @spec deferred_receipt(Sipper.AckFields.cached(), pending(), Message.t()) ::
          {:defer, Message.t(), 1}
          | {:queue, pos_integer()}
          | {:replay, Message.t(), Sipper.AckFields.destination()}
  def deferred_receipt(nil, nil, response), do: {:defer, response, 1}
  def deferred_receipt(nil, {:pending, count}, _response), do: {:queue, count + 1}
  def deferred_receipt({ack, destination}, _, _response), do: {:replay, ack, destination}

  @doc false
  @spec receipt(boolean(), Sipper.AckFields.cached(), Message.t()) ::
          :delegate | {:ack, Message.t()} | {:replay, Message.t(), Sipper.AckFields.destination()}
  def receipt(false, _cache, _response), do: :delegate
  def receipt(true, nil, response), do: {:ack, response}
  def receipt(true, {ack, destination}, _response), do: {:replay, ack, destination}

  @doc false
  @spec late_action(:fresh | :replay, binary() | nil, binary()) :: :done | :bye
  def late_action(:replay, _selected, _received), do: :done

  def late_action(:fresh, selected, received) do
    if selected == received, do: :done, else: :bye
  end

  @doc "Regenerates a colliding ACK branch deterministically."
  @spec fresh_branch(binary(), binary()) :: binary()
  def fresh_branch(ack_branch, invite_branch) do
    if ack_branch == invite_branch, do: ack_branch <> "x", else: ack_branch
  end

  @doc """
  Builds the production ACK identity used for the top Via and CSeq.
  """
  @spec identity(binary(), binary(), integer(), binary(), :inet.port_number()) :: identity()
  def identity(ack_branch, invite_branch, cseq, host, port) do
    identity(ack_branch, invite_branch, cseq, host, port, :udp)
  end

  @spec identity(binary(), binary(), integer(), binary(), :inet.port_number(), :udp | :tcp | :tls) ::
          identity()
  def identity(ack_branch, invite_branch, cseq, host, port, transport) do
    {transport, rport} =
      case transport do
        :tls -> {"TLS", ""}
        :tcp -> {"TCP", ""}
        :udp -> {"UDP", ";rport"}
      end

    %{
      via:
        "SIP/2.0/" <>
          transport <>
          " " <> host <> ":" <> Integer.to_string(port) <> rport <> ";branch=" <> ack_branch,
      cseq: cseq,
      branch: if(ack_branch == invite_branch, do: invite_branch, else: ack_branch)
    }
  end

  @doc "Builds the 2xx ACK with the supplied identity."
  @spec build(Sipper.Dialog.t(), Sipper.Message.t(), keyword(), identity()) :: Sipper.Message.t()
  def build(dialog, invite, opts, identity) do
    routes = Dialog.routing(dialog)

    request =
      Message.request("ACK", routes.request_uri)
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", Dialog.format_address(dialog.local_uri, dialog.local_tag))
      |> Message.add("To", Dialog.format_address(dialog.remote_uri, dialog.remote_tag))
      |> Message.add("Call-ID", dialog.call_id)
      |> Message.add("CSeq", Integer.to_string(identity.cseq) <> " ACK")

    request =
      Enum.reduce(routes.route_set, request, fn route, acc -> Message.add(acc, "Route", route) end)

    request =
      Enum.reduce(["Authorization", "Proxy-Authorization"], request, fn name, acc ->
        Enum.reduce(Message.get_all(invite, name), acc, fn value, inner ->
          Message.add(inner, name, value)
        end)
      end)

    body = opts[:body] || ""

    request =
      Message.set_body(
        request,
        body,
        opts[:content_type] || if(body == "", do: nil, else: "application/sdp")
      )

    %{request | headers: Sipper.AckFields.finalize(request.headers, identity.via)}
  end

  @doc "Returns the cache key for a 2xx response and its dialog."
  @spec key(Sipper.Message.t()) :: key()
  def key(response) do
    {Message.call_id(response), Message.from_tag(response), Message.to_tag(response),
     elem(Message.cseq(response), 0)}
  end

  # RFC 6026 §7.2. All forks share one INVITE retirement window.
  @doc false
  @spec invite_key(key()) :: invite_key()
  def invite_key({id, _local, _remote, number}), do: {id, number}

  @doc "Returns the cached ACK and destination for a response, if any."
  @spec cached(map(), Sipper.Message.t()) ::
          Sipper.AckFields.cached()
  def cached(cache, response), do: Map.get(cache, key(response))
end
