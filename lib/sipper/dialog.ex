defmodule Sipper.Dialog do
  @moduledoc """
  Dialog state for a UAC.

  Constructs dialog identifiers from Call-ID and tags, keeps the route set and
  remote target, and builds in-dialog requests. The application owns any body
  carried by those requests.
  """

  alias Sipper.{Address, Message, URI}

  defstruct call_id: nil,
            local_tag: nil,
            remote_tag: nil,
            local_uri: nil,
            remote_uri: nil,
            remote_target: nil,
            route_set: [],
            local_cseq: 0,
            invite_cseq: 0,
            secure: false,
            state: :early

  @type t :: %__MODULE__{}

  @doc """
  Builds the confirmed UAC dialog from the original INVITE and its 2xx.

  RFC 3261 section 12.1.2: the remote target is the Contact URI from the
  response, and the UAC route set is the Record-Route list in reverse order.
  """
  @spec from_response(Sipper.Message.t(), Sipper.Message.t()) :: t()
  def from_response(%Message{} = invite, %Message{} = response) do
    contact = response |> Message.get("Contact") |> Address.parse()
    remote_uri = response |> Message.get("To") |> Address.parse()

    %__MODULE__{
      call_id: Message.call_id(invite),
      local_tag: Message.from_tag(invite),
      remote_tag: Message.to_tag(response),
      local_uri: invite |> Message.get("From") |> Address.parse() |> Address.uri_string(),
      remote_uri: remote_uri && Address.uri_string(remote_uri),
      remote_target: contact && Address.uri_string(contact),
      route_set: uac_route_set(response),
      local_cseq: elem(Message.cseq(invite), 0),
      invite_cseq: elem(Message.cseq(invite), 0),
      secure: String.starts_with?(invite.request_uri, "sips:"),
      state: :confirmed
    }
  end

  @doc "Builds a request within the dialog without a Via header."
  @spec request(t(), binary(), keyword()) :: Sipper.Message.t()
  def request(%__MODULE__{} = dialog, method, opts \\ []) do
    routes = routing(dialog)
    cseq = dialog.local_cseq + 1

    request =
      Message.request(method, routes.request_uri)
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", format_address(dialog.local_uri, dialog.local_tag))
      |> Message.add("To", format_address(dialog.remote_uri, dialog.remote_tag))
      |> Message.add("Call-ID", dialog.call_id)
      |> Message.add("CSeq", "#{cseq} #{method}")

    request =
      Enum.reduce(routes.route_set, request, fn route, acc ->
        Message.add(acc, "Route", route)
      end)

    maybe_body(request, opts[:body], opts[:content_type])
  end

  @doc """
  Applies the UAC route-set rules of RFC 3261 section 12.2.1.1.

  With no route set the remote target is the Request-URI. A loose route makes
  the remote target the Request-URI and sends to the first route. A strict
  route puts the first route in the Request-URI and appends the remote target
  to the Route list.
  """
  @spec routing(t()) :: %{
          request_uri: binary() | nil,
          route_set: [binary()],
          destination: binary() | nil
        }
  def routing(%__MODULE__{} = dialog) do
    target = target(dialog)
    routes = Enum.map(dialog.route_set, &route_uri/1)

    case routes do
      [] ->
        %{request_uri: target, route_set: [], destination: target}

      [first | rest] ->
        if loose_route?(first) do
          %{
            request_uri: target,
            route_set: Enum.map(routes, &"<#{&1}>"),
            destination: first
          }
        else
          %{
            request_uri: first,
            route_set: Enum.map(rest, &"<#{&1}>") ++ ["<#{target}>"],
            destination: first
          }
        end
    end
  end

  @spec route_uri(binary()) :: binary()
  defp route_uri(value) do
    case Address.parse(value) do
      nil -> String.trim(value)
      address -> Address.uri_string(address)
    end
  end

  @spec loose_route?(binary()) :: boolean()
  defp loose_route?(route) do
    case URI.parse(route) do
      nil -> false
      uri -> Enum.any?(uri.params, fn {name, _} -> String.downcase(name) == "lr" end)
    end
  end

  @doc "Returns the next dialog with its local CSeq advanced."
  @spec advance(t()) :: t()
  def advance(%__MODULE__{} = dialog), do: %{dialog | local_cseq: dialog.local_cseq + 1}

  @doc "Formats a URI and tag as a SIP address value."
  @spec format_address(binary() | nil, binary() | nil) :: binary()
  def format_address(uri, nil), do: "<#{uri}>"
  def format_address(uri, tag), do: "<#{uri}>;tag=#{tag}"

  @spec maybe_body(Sipper.Message.t(), binary() | nil, binary() | nil) :: Sipper.Message.t()
  defp maybe_body(request, nil, _content_type), do: request

  defp maybe_body(request, body, content_type) when is_binary(body) do
    Message.set_body(request, body, content_type)
  end

  @doc """
  Parses the route set from Record-Route values for a UAC.

  RFC 3261 section 12.1.2: split comma-separated values, then reverse the
  complete list of route URIs. Header field order alone is not the route set.
  """
  @spec uac_route_set(Sipper.Message.t()) :: [binary()]
  def uac_route_set(%Message{} = response) do
    response
    |> Message.get_all("Record-Route")
    |> Enum.flat_map(&Message.split_unquoted(&1, ?,))
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.reverse()
  end

  @doc "Returns the remote target URI from a response Contact, if any."
  @spec remote_target(Sipper.Message.t()) :: binary() | nil
  def remote_target(%Message{} = response) do
    case response |> Message.get("Contact") |> Address.parse() do
      nil -> nil
      address -> Address.uri_string(address)
    end
  end

  @doc "True when a response identifies this dialog."
  @spec matches?(t(), Sipper.Message.t()) :: boolean()
  def matches?(%__MODULE__{} = dialog, %Message{} = message) do
    Message.call_id(message) == dialog.call_id and Message.to_tag(message) == dialog.remote_tag and
      Message.from_tag(message) == dialog.local_tag
  end

  @doc "Returns the dialog target URI used for a Request-URI."
  @spec target(t()) :: binary() | nil
  def target(%__MODULE__{} = dialog), do: dialog.remote_target || dialog.remote_uri

  @doc "Parses a URI without raising."
  @spec parse_uri(binary()) :: Sipper.URI.t() | nil
  def parse_uri(value), do: URI.parse(value)
end
