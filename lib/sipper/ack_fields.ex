defmodule Sipper.AckFields do
  @moduledoc """
  Shared ACK finalization and cache selection.

  Both the 2xx and non-2xx ACK builders pass through `finalize/2`, which
  prepends the single Via value. `choose/2` is the production cache decision:
  a cached ACK is replayed verbatim; otherwise the freshly built ACK is used.
  """

  @type headers :: [{binary(), binary()}]
  @typep socket_address :: {:inet.ip_address(), :inet.port_number()}
  @type destination :: socket_address() | {socket_address(), {binary() | nil, reference() | nil}}
  @type fresh_ack :: {Sipper.Message.t(), destination()} | :none | :fresh
  @type cached :: {Sipper.Message.t(), destination()} | nil

  @doc "Prepends the single top Via to an ACK header list."
  @spec finalize(headers(), binary()) :: headers()
  def finalize(headers, via), do: [{"Via", via} | headers]

  @doc "Returns the cached ACK verbatim, or the fresh ACK when none is cached."
  @spec choose(cached(), fresh_ack()) :: fresh_ack()
  def choose(nil, fresh), do: fresh
  def choose(cached, _fresh), do: cached
end
