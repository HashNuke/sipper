defmodule Sipper.Ack do
  @moduledoc """
  Construction and replay of the end-to-end ACK for a 2xx INVITE response.

  RFC 3261 section 13.2.2.4 sends the 2xx ACK outside the INVITE transaction:
  it has its own fresh branch, the INVITE CSeq number with the ACK method, the
  dialog route set, and the same credentials as the INVITE. Retransmitted 2xx
  responses replay exactly the cached ACK.
  """

  alias Sipper.{Dialog, Message}

  @doc "Builds the 2xx ACK with the supplied top Via value."
  def build(dialog, invite, opts, via) do
    routes = Dialog.routing(dialog)

    request =
      Message.request("ACK", routes.request_uri)
      |> Message.add("Via", via)
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", Dialog.format_address(dialog.local_uri, dialog.local_tag))
      |> Message.add("To", Dialog.format_address(dialog.remote_uri, dialog.remote_tag))
      |> Message.add("Call-ID", dialog.call_id)
      |> Message.add("CSeq", "#{dialog.invite_cseq} ACK")

    request =
      Enum.reduce(routes.route_set, request, fn route, acc -> Message.add(acc, "Route", route) end)

    request =
      Enum.reduce(["Authorization", "Proxy-Authorization"], request, fn name, acc ->
        case Message.get(invite, name) do
          nil -> acc
          value -> Message.add(acc, name, value)
        end
      end)

    body = opts[:body] || ""

    Message.set_body(
      request,
      body,
      opts[:content_type] || if(body == "", do: nil, else: "application/sdp")
    )
  end

  @doc "Returns the cache key for a 2xx response and its dialog."
  def key(response) do
    {Message.call_id(response), Message.from_tag(response), Message.to_tag(response),
     elem(Message.cseq(response), 0)}
  end

  @doc "Returns the cached ACK and destination for a response, if any."
  def cached(cache, response), do: Map.get(cache, key(response))
end
